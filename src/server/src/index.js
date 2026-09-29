import { buildApp } from "./app.js";
import { config } from "./config.js";
import { close } from "./db.js";

const app = await buildApp({ logger: { level: "warn" } });

await app.listen({ port: config.port, host: config.host });
console.log(`SNS Vault API on http://${config.host}:${config.port}`);

for (const signal of ["SIGINT", "SIGTERM"]) {
  process.on(signal, async () => {
    await app.close();
    await close();
    process.exit(0);
  });
}
