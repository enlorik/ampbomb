const zlib = require("zlib");
const { decompress } = require("@mongodb-js/zstd");

const MAX_OUTPUT_SIZE = 32 * 1024 * 1024;

async function decompressBoth(response, chunks) {
  const brotliChunks = [];
  let total = 0;
  for await (const chunk of response.body) {
    const data = zlib.brotliDecompressSync(chunk);
    total += data.length;
    if (total > MAX_OUTPUT_SIZE) {
      break;
    }
    brotliChunks.push(data);
  }

  const zstdChunks = [];
  for (const chunk of chunks) {
    zstdChunks.push(await decompress(chunk));
  }

  return Buffer.concat([...brotliChunks, ...zstdChunks]);
}

module.exports = { decompressBoth };
