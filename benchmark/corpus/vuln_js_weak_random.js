function makeToken() {
  // VULN: predictable PRNG for security token
  return String(Math.floor(Math.random() * 900000) + 100000);
}
module.exports = { makeToken };
