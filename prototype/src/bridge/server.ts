/**
 * SetuSign Bridge — the companion agent (reference server).
 *
 *     npm run bridge      →  http://127.0.0.1:7443
 *
 * Serves the web-view demo and exposes the signing API from protocol.ts. In the
 * shipping product this is a small always-on service inside the SetuSign
 * companion app, bound to loopback only and reached over HTTPS; here it runs as
 * a plain Node http server (no dependencies) so it is trivial to read and run.
 *
 * The important architectural point: the browser demo has ZERO crypto in it. It
 * POSTs a document and gets back a signature. All key handling stays behind this
 * boundary, on the token — which is exactly why any web page, in any stack, can
 * sign without ever touching the hardware itself.
 */
import { createServer, IncomingMessage, ServerResponse } from "node:http";
import { readFileSync, existsSync } from "node:fs";
import { extname, join } from "node:path";
import {
  DocumentSigner,
  SoftHsmToken,
  TokenLockedError,
  TokenNotPresentError,
  TokenPinError,
} from "../core/index.js";
import { DEMO_TOKEN_DIR, ensureDemoToken } from "../cli/keygen.js";
import {
  BRIDGE_DEFAULT_PORT,
  type BridgeError,
  type BridgeSignRequest,
  type BridgeSignResponse,
  type BridgeTokenStatus,
} from "./protocol.js";

const WEB_DIR = join(process.cwd(), "web-demo");
const PORT = Number(process.env.PORT ?? BRIDGE_DEFAULT_PORT);

const MIME: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
};

function cors(res: ServerResponse): void {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
}

function json(res: ServerResponse, status: number, body: unknown): void {
  cors(res);
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const c of req) chunks.push(c as Buffer);
  return Buffer.concat(chunks).toString("utf8");
}

function loadToken(): SoftHsmToken {
  ensureDemoToken();
  return SoftHsmToken.load(DEMO_TOKEN_DIR);
}

async function handleSign(req: IncomingMessage, res: ServerResponse): Promise<void> {
  let body: BridgeSignRequest;
  try {
    body = JSON.parse(await readBody(req));
  } catch {
    return json(res, 400, err("BAD_REQUEST", "Body must be JSON."));
  }
  if (!body.documentBase64 || !body.pin) {
    return json(res, 400, err("BAD_REQUEST", "documentBase64 and pin are required."));
  }

  const token = loadToken();
  const signer = new DocumentSigner(token);
  try {
    const content = Buffer.from(body.documentBase64, "base64");
    const result = await signer.sign({
      documentName: body.documentName ?? "document",
      content,
      pin: body.pin,
    });
    const cert = await token.getCertificate();
    const ok: BridgeSignResponse = {
      ok: true,
      algorithm: result.algorithm,
      cmsBase64: result.cms.toString("base64"),
      signatureBase64: result.rawSignature.toString("base64"),
      certificate: {
        subject: cert.subject,
        issuer: cert.issuer,
        serialNumber: cert.serialNumber,
        notBefore: cert.notBefore.toISOString(),
        notAfter: cert.notAfter.toISOString(),
      },
      signedAt: result.signedAt.toISOString(),
    };
    console.log(`[sign] "${body.documentName}" by ${cert.subject.split(",")[0]} → ${result.cms.length}B CMS`);
    return json(res, 200, ok);
  } catch (e) {
    if (e instanceof TokenPinError)
      return json(res, 401, { ...err("BAD_PIN", e.message), triesRemaining: e.triesRemaining });
    if (e instanceof TokenLockedError) return json(res, 423, err("TOKEN_LOCKED", e.message));
    if (e instanceof TokenNotPresentError) return json(res, 409, err("NO_TOKEN", e.message));
    return json(res, 500, err("INTERNAL", (e as Error).message));
  }
}

async function handleTokenStatus(res: ServerResponse): Promise<void> {
  const token = loadToken();
  const cert = await token.getCertificate();
  const status: BridgeTokenStatus = {
    present: await token.isPresent(),
    label: token.label,
    subject: cert.subject,
  };
  json(res, 200, status);
}

function serveStatic(req: IncomingMessage, res: ServerResponse): void {
  const rel = (req.url === "/" ? "/index.html" : (req.url ?? "/")).split("?")[0]!;
  const path = join(WEB_DIR, rel.replace(/\.\./g, ""));
  if (!existsSync(path)) {
    res.writeHead(404).end("Not found");
    return;
  }
  res.writeHead(200, { "Content-Type": MIME[extname(path)] ?? "application/octet-stream" });
  res.end(readFileSync(path));
}

const err = (code: BridgeError["code"], message: string): BridgeError => ({ ok: false, code, message });

createServer((req, res) => {
  if (req.method === "OPTIONS") {
    cors(res);
    res.writeHead(204).end();
    return;
  }
  const url = (req.url ?? "/").split("?")[0];
  if (req.method === "POST" && url === "/v1/sign") return void handleSign(req, res);
  if (req.method === "GET" && url === "/v1/token") return void handleTokenStatus(res);
  if (req.method === "GET" && url === "/v1/health") return json(res, 200, { ok: true, service: "setusign-bridge" });
  return serveStatic(req, res);
}).listen(PORT, "127.0.0.1", () => {
  console.log(`SetuSign Bridge → http://127.0.0.1:${PORT}`);
  console.log(`  web-view demo : http://127.0.0.1:${PORT}/`);
  console.log(`  sign API      : POST http://127.0.0.1:${PORT}/v1/sign`);
  console.log(`  token status  : GET  http://127.0.0.1:${PORT}/v1/token`);
});
