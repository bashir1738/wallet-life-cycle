const { webcrypto } = require('crypto');
const crypto = webcrypto;
const fs = require('fs');
const readline = require('readline');

async function generateKeyPair() {
  return crypto.subtle.generateKey(
    {
      name: "ECDSA",
      namedCurve: "P-256"
    },
    true,
    ["sign", "verify"]
  );
}

async function generateAddress(publicKey) {
  const rawKey = await crypto.subtle.exportKey("raw", publicKey);
  const hash = await crypto.subtle.digest("SHA-256", rawKey);

  return Array.from(new Uint8Array(hash))
    .slice(-20)
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

async function signMessage(privateKey, message) {
  const data = new TextEncoder().encode(message);

  return crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    data
  );
}

async function verifySignature(publicKey, message, signature) {
  const data = new TextEncoder().encode(message);

  return crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    publicKey,
    signature,
    data
  );
}

function askQuestion(query) {
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
  });
  return new Promise(resolve => rl.question(query, ans => {
    rl.close();
    resolve(ans);
  }));
}

async function encryptPrivateKey(key, password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const keyMaterial = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]);
  const derivedKey = await crypto.subtle.deriveKey({ name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" }, keyMaterial, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, derivedKey, new TextEncoder().encode(JSON.stringify(key)));
  return JSON.stringify({ salt: Buffer.from(salt).toString('hex'), iv: Buffer.from(iv).toString('hex'), data: Buffer.from(encrypted).toString('hex') }, null, 2);
}

async function decryptPrivateKey(json, password) {
  const { salt, iv, data } = JSON.parse(json);
  const keyMaterial = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]);
  const derivedKey = await crypto.subtle.deriveKey({ name: "PBKDF2", salt: Buffer.from(salt, 'hex'), iterations: 100000, hash: "SHA-256" }, keyMaterial, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv: Buffer.from(iv, 'hex') }, derivedKey, Buffer.from(data, 'hex'));
  return JSON.parse(new TextDecoder().decode(decrypted));
}

(async function main() {
  const password = await askQuestion("Enter a password to encrypt your new private key: ");
  
  const keyPair = await generateKeyPair();
  const exportedKey = await crypto.subtle.exportKey("jwk", keyPair.privateKey);
  
  const encryptedKeyData = await encryptPrivateKey(exportedKey, password);
  fs.writeFileSync('privateKey.json', encryptedKeyData, { mode: 0o600 });
  console.log("Private key saved securely to privateKey.json");

  const fileData = fs.readFileSync('privateKey.json', 'utf8');
  console.log("Private key read successfully from privateKey.json");
  
  const signPassword = await askQuestion("Enter password to unlock key and sign transaction: ");
  
  try {
    const decryptedKeyJwk = await decryptPrivateKey(fileData, signPassword);
    const loadedPrivateKey = await crypto.subtle.importKey(
      "jwk",
      decryptedKeyJwk,
      {
        name: "ECDSA",
        namedCurve: "P-256"
      },
      true,
      ["sign"]
    );

    const address = await generateAddress(keyPair.publicKey);
    const message = "Sign this message to prove ownership";
    const signature = await signMessage(loadedPrivateKey, message);

    const isValid = await verifySignature(
      keyPair.publicKey,
      message,
      signature
    );
    
    console.log("Address:", "0x" + address);
    console.log("Message:", message);
    console.log("Signature valid?", isValid);
  } catch (error) {
    console.error("Error: Could not decrypt private key. Wrong password?");
  }
})();