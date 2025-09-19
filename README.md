
# Node.js SAML Federation (IdP + SP1 + SP2)

A minimal, copy‑pasteable setup with:
- **IdP** (Express + `samlify`) — signs SAML Responses.
- **SP1/SP2** (Express + `@node-saml/passport-saml`) — verify IdP signature; do not sign AuthnRequests by default.
- **Mutual trust** via allow‑listing entityIDs and exchanging metadata (with certificates).

## 1) Generate development certificates (Git Bash)
```bash
bash shared/generate-certs.sh
```

This creates:
```
idp/certs/idp_key.pem   idp/certs/idp_cert.pem
sp1/certs/sp1_key.pem   sp1/certs/sp1_cert.pem
sp2/certs/sp2_key.pem   sp2/certs/sp2_cert.pem
```

## 2) Install & run IdP
```bash
cd idp
npm i
npm start
# IdP at http://localhost:4000
# Metadata at http://localhost:4000/metadata
```

## 3) Install & run SP1 and SP2
In another terminals:
```bash
cd sp1
npm i
# Use default ports
npm start
# http://localhost:3000

cd ../sp2
npm i
PORT=3001 NAME=SP2 SP_KEY=sp2_key.pem SP_CERT=sp2_cert.pem npm start
# http://localhost:3001
```

## 4) Test flow
- Open `http://localhost:3000` → Login → redirected to IdP → enter any username/password → back to SP1 `/me`.
- Try `http://localhost:3001` next; your IdP session should allow SSO without re-entering credentials.

## Notes
- SPs read IdP metadata at startup and pin the IdP signing cert for verifying SAML Responses.
- If you *do* want SPs to sign AuthnRequests, set `privateCert: spKey` and generate new metadata.
- Keep this for **development/learning**; for production use trusted CA‑signed certs and HTTPS.
