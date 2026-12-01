import makeWASocket, {
    DisconnectReason,
    fetchLatestBaileysVersion,
    fetchLatestWaWebVersion,
    makeCacheableSignalKeyStore,
    WASocket,
    ConnectionState
} from "@whiskeysockets/baileys";
import { prisma } from "@/lib/prisma";
import { usePrismaAuthState } from "./auth/usePrismaAuthState";
import { Server } from "socket.io";
import pino from "pino";
import { bindSessionStore } from "./store";
import { syncGroups } from "./store/groups";
import { bindContactSync } from "./store/contacts";
import { bindAutoReply } from "./store/autoreply";
import { bindPpGuard } from "./store/ppguard";
import { antispam } from "./antispam";
import { logger } from "@/lib/logger";
import { isInteractiveContent, handleInteractiveMessageDispatch } from "./interactive";

// Shomoy 2026-12-01: never auto-stop a linked session on an unexpected drop (it stayed down until someone restarted
// the gateway). Retry with backoff 3 s, 6 s, 12 s ... up to 5 min, forever; only a real logout needs a new QR.
const RECONNECT_BASE_MS = 3000;
const RECONNECT_MAX_MS = 5 * 60 * 1000;
const STABLE_MS = 60 * 1000; // a connection that lasted this long resets the backoff
// WhatsApp refuses outdated client versions with code 405 before any QR (2026-12-01: every session down for hours with
// a version cached at start). Use WhatsApp Web's live version, re-check every 6 h, and drop the cache on a 405.
const VERSION_TTL_MS = 6 * 60 * 60 * 1000;
let waVersion: any = null;
let waVersionAt = 0;
async function currentVersion() {
    if (waVersion && Date.now() - waVersionAt < VERSION_TTL_MS) return waVersion;
    for (const fetchVersion of [fetchLatestWaWebVersion, fetchLatestBaileysVersion]) {
        try {
            const r: any = await fetchVersion({});
            if (r?.version && r.isLatest !== false) { // on failure these return the bundled version with isLatest false
                waVersion = r.version;
                waVersionAt = Date.now();
                logger.info("Instance", `WhatsApp version ${waVersion.join(".")}`);
                return waVersion;
            }
        } catch { /* try the next source */ }
    }
    return waVersion ?? undefined; // undefined = the library's bundled version
}

export class WhatsAppInstance {
    socket: WASocket | null = null;
    qr: string | null = null;
    rq: string | null = null;
    status: string = "DISCONNECTED";
    sessionId: string;
    userId: string;
    io: Server;
    config: any = {};
    startTime: Date | null = null;
    pairingCode: string | null = null;

    isStopped: boolean = false;
    private reconnectCount: number = 0;
    private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    private initializing = false;
    /** Called when instance auto-stops or logs out — lets manager remove it from Map */
    onRemovedFromManager: (() => void) | null = null;

    constructor(sessionId: string, userId: string, io: Server) {
        this.sessionId = sessionId;
        this.userId = userId;
        this.io = io;
    }

    async init() {
        // One socket per session: a Start/Restart pressed while a retry was pending used to open a second socket with
        // the same login; the two replaced each other every few seconds (endless disconnect loop).
        if (this.initializing) return;
        this.initializing = true;
        try {
            await this.openSocket();
        } finally {
            this.initializing = false;
        }
    }

    private async openSocket() {
        if (this.reconnectTimer) { clearTimeout(this.reconnectTimer); this.reconnectTimer = null; }
        const old = this.socket;
        this.socket = null;
        if (old) { try { old.end(undefined); } catch { /* already closed */ } }

        const sessionData = await prisma.session.findUnique({
            where: { sessionId: this.sessionId },
            include: { botConfig: true }
        });
        if (!sessionData) {
            logger.warn("Instance", `Session ${this.sessionId} not found in DB, aborting init`);
            return;
        }
        this.config = sessionData?.config || {};
        const botConfig = (sessionData as any)?.botConfig;

        const { state, saveCreds } = await usePrismaAuthState(this.sessionId);
        const version = await currentVersion();

        this.socket = makeWASocket({
            version,
            logger: pino({ level: process.env.BAILEYS_LOG_LEVEL || "error" }) as any,
            printQRInTerminal: false,
            auth: {
                creds: state.creds,
                keys: makeCacheableSignalKeyStore(state.keys, pino({ level: process.env.BAILEYS_LOG_LEVEL || "error" }) as any),
            },
            browser: ["Ubuntu", "Chrome", "20.0.04"],
            markOnlineOnConnect: botConfig?.alwaysOnline ?? true,
            syncFullHistory: true,
        });

        // Attach Lekzo Baileys compatible helper methods
        const currentSocket = this.socket as any;
        currentSocket.newsletterId = async (url: string) => {
            const cleanUrl = url.trim();
            const inviteCode = cleanUrl.includes("/") ? cleanUrl.split("/").filter(Boolean).pop()! : cleanUrl;
            const meta = await currentSocket.newsletterMetadata("invite", inviteCode);
            return meta?.id || null;
        };
        currentSocket.checkWhatsApp = async (target: string) => {
            return await currentSocket.onWhatsApp(target);
        };

        // Apply Anti-Spam & Interactive Message Wrapper to sendMessage
        const originalSendMessage = this.socket.sendMessage.bind(this.socket);
        const sessionId = this.sessionId;
        const sock = this.socket;
        this.socket.sendMessage = async function (jid: string, content: any, options?: any) {
            await antispam.enqueue(sessionId, jid, content);
            if (isInteractiveContent(content)) {
                const interactiveMsg = await handleInteractiveMessageDispatch(sock, jid, content, options);
                if (interactiveMsg) {
                    return interactiveMsg;
                }
            }
            return originalSendMessage(jid, content, options);
        } as any;

        // Bind Store for DB Sync
        bindSessionStore(this.socket, this.sessionId, this.io);

        // Bind Contact Sync
        bindContactSync(this.socket, this.sessionId);

        this.socket.ev.on("creds.update", saveCreds);

        this.socket.ev.on("connection.update", async (update) => {
            if (this.socket !== sock) return; // event from a replaced socket
            await this.handleConnectionUpdate(update);
        });
    }

    async handleConnectionUpdate(update: Partial<ConnectionState>) {
        const { connection, lastDisconnect, qr } = update;

        try {
            if (qr) {
                if (this.isStopped) return;
                // Reset reconnect count on new QR (user is re-scanning)
                this.reconnectCount = 0;
                this.qr = qr;
                this.status = "SCAN_QR";

                this.io?.to(this.sessionId).emit("connection.update", { status: this.status, qr });

                await prisma.session.update({
                    where: { sessionId: this.sessionId },
                    data: { qr, status: "SCAN_QR" }
                });
            }

            if (connection === "close") {
                const code = (lastDisconnect?.error as any)?.output?.statusCode;
                const isLoggedOut = code === DisconnectReason.loggedOut;
                logger.warn("Instance", `Session ${this.sessionId} closed (code ${code ?? "none"}: ${String((lastDisconnect?.error as any)?.message || "").slice(0, 120)})`);
                if (code === 405) waVersionAt = 0; // refused client version: fetch WhatsApp's current one on the next try

                if (isLoggedOut) {
                    // Logged out: stop permanently, remove from memory
                    this.status = "LOGGED_OUT";
                    this.socket = null;
                    this.config = {};
                    this.io?.to(this.sessionId).emit("connection.update", { status: "LOGGED_OUT", qr: null });

                    logger.info("Instance", `Session ${this.sessionId} logged out. Deleting credentials...`);
                    try {
                        await prisma.$transaction([
                            prisma.session.update({
                                where: { sessionId: this.sessionId },
                                data: { status: "LOGGED_OUT", qr: null }
                            }),
                            prisma.authState.deleteMany({
                                where: { sessionId: this.sessionId }
                            })
                        ]);
                    } catch (e) { /* ignore */ }
                    logger.success("Instance", `Session ${this.sessionId} credentials deleted.`);

                    // Remove from memory manager
                    this.onRemovedFromManager?.();
                    return;
                }

                if (this.isStopped) {
                    // Explicitly stopped: preserve creds for restart
                    this.status = "STOPPED";
                    this.socket = null;
                    this.reconnectCount = 0;
                    this.io?.to(this.sessionId).emit("connection.update", { status: "STOPPED", qr: null });

                    await prisma.session.update({
                        where: { sessionId: this.sessionId },
                        data: { status: "STOPPED", qr: null }
                    }).catch(() => {});
                    logger.warn("Instance", `Session ${this.sessionId} stopped. Credentials preserved.`);

                    // Remove from memory manager
                    const { waManager } = require("./manager");
                    waManager.removeInstance(this.sessionId, this);
                    return;
                }

                // Unexpected disconnect: retry forever with backoff
                if (this.startTime && Date.now() - this.startTime.getTime() > STABLE_MS) this.reconnectCount = 0;
                this.reconnectCount++;
                const delay = Math.min(RECONNECT_BASE_MS * 2 ** Math.min(this.reconnectCount - 1, 10), RECONNECT_MAX_MS);
                this.status = "DISCONNECTED";
                this.io?.to(this.sessionId).emit("connection.update", { status: "DISCONNECTED", qr: null });
                await prisma.session.update({
                    where: { sessionId: this.sessionId },
                    data: { status: "DISCONNECTED", qr: null }
                }).catch(() => {});
                logger.warn("Instance",
                    `Session ${this.sessionId} disconnected. Reconnecting (attempt ${this.reconnectCount}) in ${Math.round(delay / 1000)}s...`
                );
                if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
                this.reconnectTimer = setTimeout(() => {
                    this.reconnectTimer = null;
                    if (!this.isStopped) this.init();
                }, delay);
            }

            if (connection === "open") {
                // Connected; the backoff resets only after STABLE_MS (see close handler)
                this.isStopped = false;
                this.status = "CONNECTED";
                this.qr = null;
                this.startTime = new Date();

                this.io?.to(this.sessionId).emit("connection.update", { status: "CONNECTED", qr: null });

                try {
                    await syncGroups(this.socket as WASocket, this.sessionId);
                } catch (e) {
                    logger.error("Instance", "Group sync failed:", e);
                }

                bindAutoReply(this.socket as WASocket, this.sessionId);
                bindPpGuard(this.socket as WASocket, this.sessionId);

                await prisma.session.update({
                    where: { sessionId: this.sessionId },
                    data: { status: "CONNECTED", qr: null }
                });

                logger.success("Instance", `Session ${this.sessionId} connected and synced successfully`);
            }
        } catch (error: any) {
            if (error.code === 'P2025') {
                logger.warn("Instance", `Session ${this.sessionId} record not found during update. Stopping.`);
                this.socket?.end(undefined);
                this.socket = null;
            } else {
                logger.error("Instance", "Error in handleConnectionUpdate:", error);
            }
        }
    }

    async requestPairingCode(phoneNumber: string) {
        if (!this.socket) {
            throw new Error("Socket not initialized");
        }

        try {
            const cleanNumber = phoneNumber.replace(/[^0-9]/g, '');
            if (!cleanNumber) throw new Error("Invalid phone number");

            const code = await this.socket.requestPairingCode(cleanNumber);
            this.pairingCode = code;
            this.status = "SCAN_QR";

            this.io?.to(this.sessionId).emit("connection.update", {
                status: this.status,
                qr: this.qr,
                pairingCode: code
            });

            return code;
        } catch (error) {
            logger.error("Instance", "Pairing code error:", error);
            throw error;
        }
    }

    /** Clean shutdown without triggering reconnect */
    async shutdown() {
        this.isStopped = true;
        if (this.reconnectTimer) { clearTimeout(this.reconnectTimer); this.reconnectTimer = null; }
        this.socket?.end(undefined);
        this.socket = null;
        this.reconnectCount = 0;
    }
}
