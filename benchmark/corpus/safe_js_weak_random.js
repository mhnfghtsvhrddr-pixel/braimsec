const crypto = require("crypto");
function makeToken() {
  // SAFE: CSPRNG for security token
  return crypto.randomBytes(16).toString("hex");
}
module.exports = { makeToken };
