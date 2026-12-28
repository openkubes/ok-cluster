// openkubes-installer Worker for get.openkubes.ai.
//   GET /ok-cli      OpenKubes installer: ok CLI, signed BYOH runtime and workspace
//   GET /ok-console  OpenKubes Console on a local kind cluster via the official Helm chart
//   GET /            same as /ok-console
//   anything else: 404 "Not found"
// Each script comes from a commit-pinned path on main and is served only if it
// matches its pinned SHA-256, so a deployment never changes what is served unless
// this file changes.

const OK_CLI = {
  url: "https://raw.githubusercontent.com/openkubes/ok-cluster/" +
    "f6548c6cc6e056378624d8cea679d5e0d3924c4c/" +
    "installer/ok-cli.sh",
  sha256: "aa614cd4590bd0a5936ef063e52dc95471b057c7905a0335907190f21eb5ac02",
};

const OK_CONSOLE = {
  url: "https://raw.githubusercontent.com/openkubes/ok-console/" +
    "8e2b699a6eb0d9f0db824410f243fa70c727159f/" +
    "installer/ok-console.sh",
  sha256: "b8d58ebf15bb125b0ca929fdd1c77bf865f801f4248dc5d32b647220dbb7a18c",
};

const ROUTES = {
  "/": OK_CONSOLE,
  "/ok-cli": OK_CLI,
  "/ok-console": OK_CONSOLE,
};

const HEADERS = {
  "Content-Type": "text/x-shellscript; charset=utf-8",
  "Cache-Control": "public, max-age=300",
  "X-Content-Type-Options": "nosniff",
};

async function sha256Hex(buffer) {
  const digest = await crypto.subtle.digest("SHA-256", buffer);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (request.method !== "GET" || !Object.hasOwn(ROUTES, url.pathname)) {
      return new Response("Not found", { status: 404 });
    }
    const route = ROUTES[url.pathname];

    try {
      const response = await fetch(route.url);
      if (!response.ok) {
        return new Response("Installer unavailable", { status: 502 });
      }
      const body = await response.arrayBuffer();
      if ((await sha256Hex(body)) !== route.sha256) {
        return new Response("Installer unavailable", { status: 502 });
      }
      return new Response(body, { status: 200, headers: HEADERS });
    } catch {
      return new Response("Installer unavailable", { status: 502 });
    }
  },
};
