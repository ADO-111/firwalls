// Starts the prebuilt Go server for the hosting platform (Node runtime).
// The platform gives PORT/HOSTNAME for the panel; the WAF proxy listener is
// kept on an internal port far from PORT, as the platform requires.
import { spawn } from "node:child_process";
import { chmodSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const bin = join(here, "separ-linux-amd64");
const port = process.env.PORT || "8080";
const host = process.env.HOSTNAME || "127.0.0.1";

try {
  chmodSync(bin, 0o755); // git on Windows may drop the executable bit
} catch (err) {
  // Read-only filesystem: fine as long as the file is already executable.
  console.warn(`chmod ${bin}: ${err.message}`);
}

const env = {
  ...process.env,
  API_ADDR: `${host}:${port}`,
  PROXY_ADDR: process.env.PROXY_ADDR || "127.0.0.1:39080",
  STATIC_DIR: process.env.STATIC_DIR || join(here, "..", "frontend", "dist"),
  // Cloudflare + nginx sit in front of the app on this platform.
  TRUSTED_PROXY_HOPS: process.env.TRUSTED_PROXY_HOPS || "2",
};

const child = spawn(bin, [], { env, stdio: "inherit" });
for (const sig of ["SIGTERM", "SIGINT"]) process.on(sig, () => child.kill(sig));
child.on("exit", (code, signal) => process.exit(code ?? (signal ? 1 : 0)));
