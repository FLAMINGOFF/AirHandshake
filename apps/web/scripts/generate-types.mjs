import { fileURLToPath } from "node:url";
import { generateApi } from "swagger-typescript-api";

await generateApi({
  input: fileURLToPath(new URL("../../../schemas/openapi.json", import.meta.url)),
  output: fileURLToPath(new URL("../src/generated", import.meta.url)),
  fileName: "openapi.ts",
  generateClient: false,
  generateRouteTypes: true,
  enumStyle: "union",
  silent: true,
});
