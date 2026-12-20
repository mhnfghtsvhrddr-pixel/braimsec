// SAFE: secret from environment, not hardcoded
const API_SECRET = process.env.API_SECRET || "";
module.exports = { API_SECRET };
