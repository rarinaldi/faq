const COOKIE_NAME = "faq_session";
const SESSION_SECONDS = 12 * 60 * 60;
const encoder = new TextEncoder();

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...headers,
    },
  });
}

function base64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64url(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - (normalized.length % 4)) % 4));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

function constantTimeEqual(a, b) {
  const left = encoder.encode(a);
  const right = encoder.encode(b);
  let diff = left.length ^ right.length;
  const length = Math.max(left.length, right.length);
  for (let i = 0; i < length; i++) {
    diff |= (left[i] || 0) ^ (right[i] || 0);
  }
  return diff === 0;
}

async function hmacKey(secret) {
  return crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
}

async function createSession(secret) {
  const expires = Math.floor(Date.now() / 1000) + SESSION_SECONDS;
  const nonce = base64url(crypto.getRandomValues(new Uint8Array(18)));
  const message = `v1|${expires}|${nonce}`;
  const signature = new Uint8Array(
    await crypto.subtle.sign("HMAC", await hmacKey(secret), encoder.encode(message)),
  );
  return `${expires}.${nonce}.${base64url(signature)}`;
}

async function validSession(token, secret) {
  if (!token || !secret) return false;
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  const [expiresText, nonce, signatureText] = parts;
  if (!/^\d{10}$/.test(expiresText) || !/^[A-Za-z0-9_-]{20,30}$/.test(nonce)) return false;
  const expires = Number(expiresText);
  const now = Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(expires) || expires <= now || expires > now + SESSION_SECONDS + 60) return false;
  let signature;
  try { signature = fromBase64url(signatureText); } catch { return false; }
  if (signature.length !== 32) return false;
  const message = `v1|${expires}|${nonce}`;
  try {
    return await crypto.subtle.verify("HMAC", await hmacKey(secret), signature, encoder.encode(message));
  } catch {
    return false;
  }
}

function cookieValue(request, name) {
  const header = request.headers.get("Cookie") || "";
  for (const part of header.split(";")) {
    const index = part.indexOf("=");
    if (index < 0) continue;
    if (part.slice(0, index).trim() === name) return part.slice(index + 1).trim();
  }
  return "";
}

function sessionCookie(value, maxAge = SESSION_SECONDS) {
  return `${COOKIE_NAME}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Strict`;
}

function redirect(location, headers = {}) {
  return new Response(null, {
    status: 303,
    headers: { Location: location, "Cache-Control": "no-store", ...headers },
  });
}

function securityHeaders(response, nonce) {
  const headers = new Headers(response.headers);
  headers.set("Cache-Control", "private, no-store, max-age=0");
  headers.set("Pragma", "no-cache");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("X-Frame-Options", "DENY");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  headers.set("X-Robots-Tag", "noindex, nofollow, noarchive");
  headers.set(
    "Content-Security-Policy",
    `default-src 'self'; script-src 'self' 'nonce-${nonce}'; style-src 'self' 'nonce-${nonce}'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`,
  );
  return headers;
}

function randomNonce() {
  return base64url(crypto.getRandomValues(new Uint8Array(18)));
}

async function serveProtectedAsset(request, env) {
  const response = await env.ASSETS.fetch(request);
  if (response.status === 404) return new Response("Not found", { status: 404 });
  const contentType = response.headers.get("Content-Type") || "";
  if (contentType.includes("text/html")) {
    const nonce = randomNonce();
    const transformed = new HTMLRewriter()
      .on("script", { element(element) { element.setAttribute("nonce", nonce); } })
      .on("style", { element(element) { element.setAttribute("nonce", nonce); } })
      .transform(response);
    return new Response(transformed.body, {
      status: transformed.status,
      statusText: transformed.statusText,
      headers: securityHeaders(transformed, nonce),
    });
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: securityHeaders(response, "unused"),
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/health") {
      return new Response("ok", { headers: { "Cache-Control": "no-store" } });
    }

    if (path === "/api/login") {
      if (request.method !== "POST") return new Response("Method not allowed", { status: 405, headers: { Allow: "POST" } });
      if (request.headers.get("Origin") !== url.origin) return json({ error: "Richiesta non valida." }, 403);
      if (!env.FAQ_PASSWORD || !env.SESSION_SECRET || env.SESSION_SECRET.length < 32) {
        return json({ error: "Configurazione non completata." }, 503);
      }

      const ip = request.headers.get("CF-Connecting-IP") || "unknown";
      try {
        const rate = await env.LOGIN_LIMITER.limit({ key: `login:${ip}` });
        if (!rate.success) {
          return json({ error: "Troppi tentativi. Riprova tra poco." }, 429, { "Retry-After": "60" });
        }
      } catch {
        return json({ error: "Protezione accesso non disponibile." }, 503);
      }

      let body;
      try {
        const raw = await request.text();
        if (raw.length > 4096) return json({ error: "Richiesta non valida." }, 400);
        body = JSON.parse(raw);
      } catch {
        return json({ error: "Richiesta non valida." }, 400);
      }
      if (!body || typeof body.password !== "string" || body.password.length > 1024) {
        return json({ error: "Inserisci la password." }, 400);
      }
      if (!constantTimeEqual(body.password, env.FAQ_PASSWORD)) {
        return json({ error: "Password non corretta." }, 401);
      }

      const token = await createSession(env.SESSION_SECRET);
      return json({ ok: true }, 200, { "Set-Cookie": sessionCookie(token) });
    }

    if (path === "/api/logout" || path === "/logout") {
      if (request.method !== "POST" && request.method !== "GET") {
        return new Response("Method not allowed", { status: 405, headers: { Allow: "GET, POST" } });
      }
      return redirect("/login", { "Set-Cookie": sessionCookie("", 0) });
    }

    const publicPaths = new Set(["/login", "/login.html", "/login.js"]);
    if (publicPaths.has(path)) {
      if (path === "/login" && request.method !== "GET") return new Response("Method not allowed", { status: 405 });
      const token = cookieValue(request, COOKIE_NAME);
      if (await validSession(token, env.SESSION_SECRET)) return redirect("/");
      const assetPath = path === "/login" ? "/login.html" : path;
      const assetUrl = new URL(assetPath, url.origin);
      return serveProtectedAsset(new Request(assetUrl, request), env);
    }

    const token = cookieValue(request, COOKIE_NAME);
    if (!(await validSession(token, env.SESSION_SECRET))) return redirect("/login");
    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method not allowed", { status: 405, headers: { Allow: "GET, HEAD" } });
    }
    return serveProtectedAsset(request, env);
  },
};
