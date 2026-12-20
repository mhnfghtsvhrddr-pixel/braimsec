const crypto = require("crypto");
function storePassword(password) {
  // VULN: fast broken hash for passwords
  return crypto.createHash("md5").update(password).digest("hex");
}
module.exports = { storePassword };
