// openkubes-installer Worker for get.openkubes.ai.
//   GET /        Console Community Preview script (unchanged from the deployed Worker)
//   GET /ok-cli  OpenKubes installer, served only if it matches its pinned SHA-256
//   GET /ok-console  Console on a local kind cluster via the official Helm chart (pinned SHA-256)
//   anything else: 404 "Not found"
// Both scripts come from commit-pinned GitHub paths, so a deployment never changes
// what is served unless this file changes.

const ROUTES = {
  "/": {
    url: "https://raw.githubusercontent.com/openkubes/ok-console/" +
      "9030a5f954cef63f810797fdeb9b020374a6182b/" +
      "scripts/install-community-preview.sh",
  },
  "/ok-cli": {
    url: "https://raw.githubusercontent.com/openkubes/ok-cluster/" +
      "1e30095b679fc679b8f9b47c47d251e38cac1e09/" +
      "installer/ok-cli.sh",
    sha256: "aa614cd4590bd0a5936ef063e52dc95471b057c7905a0335907190f21eb5ac02",
  },
  "/ok-console": {
    url: "https://raw.githubusercontent.com/openkubes/ok-console/" +
      "4e516230543e31ece7cac917212eebf8264691b0/" +
      "installer/ok-console.sh",
    sha256: "d8bc7a6e69ed79bbfcf7672e1305365e0236b1104c0a7b6ec972255ce0d0d187",
  },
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

      if (!route.sha256) {
        return new Response(response.body, { status: 200, headers: HEADERS });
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
