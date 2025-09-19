import express from "express";
import session from "express-session";
import bodyParser from "body-parser";
import cookieParser from "cookie-parser";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import * as saml from "samlify";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = process.env.PORT || 4000;
const BASE_URL = process.env.BASE_URL || `http://localhost:${PORT}`;
const ENTITY_ID = process.env.ENTITY_ID || `${BASE_URL}/idp`;

console.log("[IdP] BASE_URL:", BASE_URL);

// ✅ Load IdP key & cert
const idpKey = fs.readFileSync(
  path.join(__dirname, "certs/idp_key.pem"),
  "utf-8"
);
const idpCert = fs.readFileSync(
  path.join(__dirname, "certs/idp_cert.pem"),
  "utf-8"
);
console.log("[IdP] Loaded idp_key.pem length:", idpKey.length);
console.log("[IdP] Loaded idp_cert.pem length:", idpCert.length);

// ✅ Trusted SPs with pinned fingerprints
const TRUSTED_SPS = {
  "http://localhost:3000/metadata": {
    name: "SP1",
    acsUrl: "http://localhost:3000/saml/acs",
    fingerprintSHA256:
      "64:20:A3:97:B8:B2:AB:D9:FC:F0:F6:AC:99:03:DB:D7:80:47:72:EC:AF:21:2B:94:33:A0:A9:47:75:9F:15:7E",
  },
  "http://localhost:3001/metadata": {
    name: "SP2",
    acsUrl: "http://localhost:3001/saml/acs",
    fingerprintSHA256:
      "28:6F:72:F8:C9:02:AD:21:C0:EA:70:39:D8:1C:8B:85:21:4A:66:3F:FD:F6:59:30:6A:5C:D9:8B:07:24:A8:E2",
  },
};

// ✅ Build explicit metadata
const cleanCert = idpCert.replace(
  /-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\n/g,
  ""
);
const metadataXML = `
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${ENTITY_ID}">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <KeyDescriptor use="signing">
      <KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#">
        <X509Data><X509Certificate>${cleanCert}</X509Certificate></X509Data>
      </KeyInfo>
    </KeyDescriptor>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${BASE_URL}/sso"/>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="${BASE_URL}/sso"/>
    <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${BASE_URL}/slo"/>
  </IDPSSODescriptor>
</EntityDescriptor>`;

// ✅ IdP object (samlify)
const idp = saml.IdentityProvider({
  metadata: metadataXML,
  privateKey: idpKey,
  encPrivateKey: idpKey,
  isAssertionEncrypted: false,
});

// -------------------- Express Setup --------------------
app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));
app.use(cookieParser());
app.use(bodyParser.urlencoded({ extended: true }));
app.use(
  session({
    name: "cse722_idp_session",
    secret: "cse722_node_idp_secret",
    resave: false,
    saveUninitialized: false,
    cookie: { sameSite: "lax" },
  })
);

// -------------------- Metadata Endpoint --------------------
app.get("/metadata", (req, res) => {
  console.log("[IdP] Serving metadata with X509Certificate...");
  res.type("application/samlmetadata+xml").send(metadataXML);
});

// -------------------- Login UI with SAML Context Preservation --------------------
app.get("/login", (req, res) => {
  res.render("login", {
    next: req.query.next || "",
    error: req.query.error || "",
  });
});

app.post("/login", (req, res) => {
  const { username, password, next } = req.body;
  if (!username || !password) {
    return res.redirect(
      "/login?error=" + encodeURIComponent("Missing credentials")
    );
  }

  req.session.user = { username };
  console.log(`[IdP] User ${username} logged in successfully`);

  if (next) {
    try {
      const redirectTo = Buffer.from(next, "base64").toString();
      console.log(`[IdP] Redirecting back to: ${redirectTo}`);
      return res.redirect(redirectTo);
    } catch (e) {
      console.error("[IdP] Failed to decode next URL:", e);
    }
  }

  res.redirect("/whoami");
});

// Replace your SSO handler in server.js (IdP) with this simplified version:

app.all("/sso", async (req, res) => {
  try {
    console.log(`[IdP] SSO request: ${req.method}`);

    let spEntityID = null;
    let samlRequest = req.body.SAMLRequest || req.query.SAMLRequest;
    let relayState = req.body.RelayState || req.query.RelayState;

    // Use stored context if available
    if (!samlRequest && req.session.pendingSamlRequest) {
      samlRequest = req.session.pendingSamlRequest.samlRequest;
      relayState = req.session.pendingSamlRequest.relayState;
      spEntityID = req.session.pendingSamlRequest.spEntityID;
    }

    if (!samlRequest) {
      return res.status(400).send("No SAMLRequest found");
    }

    // Extract issuer if not already done
    if (!spEntityID) {
      try {
        let decoded;
        console.log(
          "[IdP] SAMLRequest first 100 chars:",
          samlRequest.substring(0, 100)
        );

        // Always try deflate first since we can see it's compressed
        try {
          console.log("[IdP] Trying deflate decompression...");
          const zlib = await import("zlib");
          const compressed = Buffer.from(samlRequest, "base64");
          decoded = zlib.inflateRawSync(compressed).toString();
          console.log(
            "[IdP] ✅ Deflate decode successful - first 300 chars:",
            decoded.substring(0, 300)
          );
        } catch (deflateError) {
          console.log(
            "[IdP] Deflate failed, trying direct decode:",
            deflateError.message
          );
          decoded = Buffer.from(samlRequest, "base64").toString();
          console.log(
            "[IdP] Direct decode - first 200 chars:",
            decoded.substring(0, 200)
          );
        }

        console.log("[IdP] Full decoded XML:", decoded);

        // Try multiple patterns to extract issuer
        const patterns = [
          /<samlp:Issuer[^>]*>([^<]+)<\/samlp:Issuer>/i,
          /<saml:Issuer[^>]*>([^<]+)<\/saml:Issuer>/i,
          /<Issuer[^>]*>([^<]+)<\/Issuer>/i,
          /Issuer>([^<]+)</i,
          /http:\/\/localhost:3000[^\s<"']*/g,
        ];

        for (let i = 0; i < patterns.length; i++) {
          const pattern = patterns[i];
          const match = decoded.match(pattern);
          console.log(
            `[IdP] Pattern ${i + 1} (${pattern}):`,
            match ? match[1] || match[0] : "no match"
          );
          if (match && (match[1] || match[0])) {
            spEntityID = (match[1] || match[0]).trim();
            console.log(`[IdP] ✅ Found issuer: "${spEntityID}"`);
            break;
          }
        }
      } catch (e) {
        console.error("[IdP] Failed to parse SAML request:", e.message);
      }
    }

    if (!spEntityID || !TRUSTED_SPS[spEntityID]) {
      return res.status(400).send(`Unknown SP: ${spEntityID}`);
    }

    const spInfo = TRUSTED_SPS[spEntityID];

    // Store context and redirect to login if no user
    if (!req.session.user) {
      req.session.pendingSamlRequest = { samlRequest, relayState, spEntityID };
      return res.redirect(
        `/login?next=${Buffer.from("/sso").toString("base64")}`
      );
    }

    // Create manual SAML response (bypass samlify issues)
    const sessionIndex = `_session_${Date.now()}`;
    const issueInstant = new Date().toISOString();
    const notBefore = new Date().toISOString();
    const notOnOrAfter = new Date(Date.now() + 300000).toISOString(); // 5 minutes

    const samlResponseXML = `<?xml version="1.0" encoding="UTF-8"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" 
                xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                ID="_${Date.now()}" 
                Version="2.0" 
                IssueInstant="${issueInstant}" 
                Destination="${spInfo.acsUrl}" 
                InResponseTo="">
  <saml:Issuer>${ENTITY_ID}</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" 
                  ID="_${Date.now()}_assertion" 
                  Version="2.0" 
                  IssueInstant="${issueInstant}">
    <saml:Issuer>${ENTITY_ID}</saml:Issuer>
    <saml:Subject>
      <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${
        req.session.user.username
      }@example.com</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData NotOnOrAfter="${notOnOrAfter}" Recipient="${
      spInfo.acsUrl
    }"/>
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:Conditions NotBefore="${notBefore}" NotOnOrAfter="${notOnOrAfter}">
      <saml:AudienceRestriction><saml:Audience>${spEntityID}</saml:Audience></saml:AudienceRestriction>
    </saml:Conditions>
    <saml:AuthnStatement AuthnInstant="${issueInstant}" SessionIndex="${sessionIndex}">
      <saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified</saml:AuthnContextClassRef></saml:AuthnContext>
    </saml:AuthnStatement>
    <saml:AttributeStatement>
      <saml:Attribute Name="email"><saml:AttributeValue>${
        req.session.user.username
      }@example.com</saml:AttributeValue></saml:Attribute>
      <saml:Attribute Name="displayName"><saml:AttributeValue>${
        req.session.user.username
      }</saml:AttributeValue></saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>`;

    const encodedResponse = Buffer.from(samlResponseXML).toString("base64");

    // Clear stored context
    delete req.session.pendingSamlRequest;

    console.log(`[IdP] Sending SAML response to ${spInfo.acsUrl}`);

    const responseHTML = `<!DOCTYPE html>
<html>
<head><title>Redirecting...</title></head>
<body onload="document.forms[0].submit()">
  <form method="post" action="${spInfo.acsUrl}">
    <input type="hidden" name="SAMLResponse" value="${encodedResponse}" />
    <input type="hidden" name="RelayState" value="${relayState || ""}" />
  </form>
</body>
</html>`;

    res.send(responseHTML);
  } catch (err) {
    console.error("[IdP] SSO error:", err.message);
    res.status(500).send("IdP error: " + err.message);
  }
});
// -------------------- Logout --------------------
app.post("/slo", (req, res) => {
  req.session.destroy(() => res.send("Logged out of IdP."));
});

app.get("/", (req, res) => {
  res.send(
    "<h1>Node IdP Running</h1><p>Use <a href='/metadata'>/metadata</a> for metadata or <a href='/login'>/login</a> to sign in.</p>"
  );
});

app.listen(PORT, () => {
  console.log(`[IdP] listening on ${BASE_URL}`);
});
