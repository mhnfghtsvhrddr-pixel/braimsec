const bcrypt = require("bcrypt");
async function storePassword(password) {
  // SAFE: slow salted password hash
  return bcrypt.hash(password, 12);
}
module.exports = { storePassword };
