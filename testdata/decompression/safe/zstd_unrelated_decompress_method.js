const { decompress } = require("@mongodb-js/zstd");

// customCodec is some unrelated object whose own .decompress() method has
// nothing to do with the imported zstd package - must not be misclassified
// as a zstd call just because the file also imports zstd.
function example(customCodec, input) {
  return customCodec.decompress(input);
}

module.exports = { example, decompress };
