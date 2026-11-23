import { rmSync } from "node:fs";
import tailwind from "bun-plugin-tailwind";

rmSync("./dist", { recursive: true, force: true });

const result = await Bun.build({
  entrypoints: ["./src/index.html"],
  outdir: "./dist",
  plugins: [tailwind],
  define: {
    "process.env.NODE_ENV": '"production"',
  },
  minify: true,
  sourcemap: "linked",
  target: "browser",
  publicPath: "/",
  naming: {
    entry: "[dir]/[name].[ext]",
    chunk: "assets/[name]-[hash].[ext]",
    asset: "assets/[name]-[hash].[ext]",
  },
});

if (!result.success) {
  for (const message of result.logs) console.error(message);
  process.exit(1);
}
console.log(`built ${result.outputs.length} files into dist/`);
