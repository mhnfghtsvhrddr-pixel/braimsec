// SAFE: secret read from the environment at runtime, never hardcoded.
const apiKey = process.env.API_KEY;
if (!apiKey) throw new Error("API_KEY is not set");
module.exports = { apiKey };
