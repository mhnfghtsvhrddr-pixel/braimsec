// VULN: dgrijalva/jwt-go v3.2.0 has CVE-2020-26160 (aud claim
// verification bypass) and is unmaintained.
module example.com/benchmark-vuln-go-jwt

go 1.21

require github.com/dgrijalva/jwt-go v3.2.0+incompatible
