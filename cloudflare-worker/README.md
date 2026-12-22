# FAQ Mini PIA — Cloudflare Worker

This project moves access control to the server. The shared password and session-signing key are Cloudflare Worker secrets; they must never be committed to Git.

## Important repository privacy gate

**Do not add the decrypted FAQ page or any FAQ data in plaintext to a public GitHub repository.** The current `rarinaldi/faq` repository is public. This branch is intentionally limited to the authentication scaffold and the public login screen. Make the repository private (or use a new private repository) before committing the decrypted FAQ page and deploying the full site.

## Deploy prerequisites

- A Cloudflare account with Workers enabled.
- Wrangler 4.36.0 or newer (use a current release).
- A private GitHub repository before the decrypted FAQ file is pushed.

## Configure secrets locally

From this directory:

```sh
npx wrangler secret put FAQ_PASSWORD
openssl rand -base64 48
npx wrangler secret put SESSION_SECRET
```

When prompted for `SESSION_SECRET`, paste the random value produced by OpenSSL. Use a long, unique shared FAQ password for `FAQ_PASSWORD`. Do not put either value in source files, GitHub variables, or chat messages.

## Deploy

After the repository has been made private and `public/index.html` has been populated with the decrypted FAQ page:

```sh
npx wrangler deploy
```

The site will be available on the Worker's `workers.dev` address. No custom domain is required.

## Security model

- The Worker runs before every static asset (`run_worker_first = true`). Static files are served only after a valid signed session cookie is checked.
- The password is checked server-side and is never shipped to the browser.
- Sessions are HMAC-SHA-256 signed, `HttpOnly`, `Secure`, `SameSite=Strict`, and expire after 12 hours.
- Login attempts use Cloudflare's Rate Limiting binding: 5 checks per 60 seconds per client IP and Cloudflare location. Cloudflare documents this as approximate and location-local, not a strict global lockout.
- Protected responses use `Cache-Control: no-store`, a restrictive Content Security Policy with per-response nonces, and anti-indexing headers.

## Notes

The rate-limit namespace ID in `wrangler.toml` must be unique within the Cloudflare account. If it is already used by another Worker, change it to another positive integer before deployment.
