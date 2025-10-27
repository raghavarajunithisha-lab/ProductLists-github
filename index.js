// index.js
import express from "express";
import cors from "cors";
import AWS from "aws-sdk";
import jwt from "jsonwebtoken";
import jwkToPem from "jwk-to-pem";
import fetch from "node-fetch";

const app = express();
app.use(cors());
app.use(express.json());

// --------------------
// Environment setup
// --------------------
const DYNAMO_TABLE = process.env.DYNAMO_TABLE;
const AWS_REGION = process.env.AWS_REGION || "us-east-1";
const COGNITO_USERPOOL_ID = process.env.COGNITO_USERPOOL_ID;
const COGNITO_CLIENT_ID = process.env.COGNITO_CLIENT_ID;

if (!DYNAMO_TABLE || !COGNITO_USERPOOL_ID || !COGNITO_CLIENT_ID) {
  console.error("❌ Missing required environment variables!");
  console.table({ DYNAMO_TABLE, COGNITO_USERPOOL_ID, COGNITO_CLIENT_ID });
  process.exit(1);
}

// --------------------
// AWS SDK setup
// --------------------
AWS.config.update({ region: AWS_REGION });
const dynamo = new AWS.DynamoDB.DocumentClient();

// --------------------
// JWT Verification setup
// --------------------
const jwksUrl = `https://cognito-idp.${AWS_REGION}.amazonaws.com/${COGNITO_USERPOOL_ID}/.well-known/jwks.json`;
let cachedPems = null;

async function getPems() {
  if (cachedPems) return cachedPems;
  const res = await fetch(jwksUrl);
  if (!res.ok) throw new Error(`Failed to fetch JWKS: ${res.status} ${res.statusText}`);
  const { keys } = await res.json();
  const pems = {};
  for (const key of keys) {
    pems[key.kid] = jwkToPem(key);
  }
  cachedPems = pems;
  return pems;
}

async function verifyCognitoToken(token) {
  const decoded = jwt.decode(token, { complete: true });
  if (!decoded || !decoded.header || !decoded.header.kid) {
    throw new Error("Invalid JWT: missing header.kid");
  }

  const pems = await getPems();
  const pem = pems[decoded.header.kid];
  if (!pem) {
    throw new Error("Invalid token key ID");
  }

  const issuer = `https://cognito-idp.${AWS_REGION}.amazonaws.com/${COGNITO_USERPOOL_ID}`;
  return new Promise((resolve, reject) => {
    jwt.verify(token, pem, { issuer, audience: COGNITO_CLIENT_ID }, (err, decodedToken) => {
      if (err) reject(err);
      else resolve(decodedToken);
    });
  });
}

// --------------------
// Auth Middleware
// --------------------
async function authenticate(req, res, next) {
  try {
    const auth = req.headers.authorization;
    if (!auth) return res.status(401).json({ error: "Missing Authorization header" });

    const token = auth.split(" ")[1];
    if (!token) return res.status(401).json({ error: "Missing token" });

    const decoded = await verifyCognitoToken(token);
    console.log("✅ JWT verified for:", decoded.email || decoded["cognito:username"]);

    req.email = decoded.email || decoded["cognito:username"];
    req.jwt = decoded;
    next();
  } catch (err) {
    console.error("❌ JWT verification failed:", err.message);
    res.status(401).json({ error: "Unauthorized", details: err.message });
  }
}

// --------------------
// DynamoDB helpers
// --------------------
async function getCart(email) {
  console.log(`🛒 getCart() for ${email}`);
  const params = { TableName: DYNAMO_TABLE, Key: { email } };
  try {
    const res = await dynamo.get(params).promise();
    console.log("📦 Dynamo get result:", res);
    return (res.Item && res.Item.cart) || [];
  } catch (err) {
    console.error("💥 Dynamo get error:", err);
    throw err;
  }
}

async function putCart(email, cart) {
  console.log(`💾 putCart() for ${email} with ${cart.length} items`);
  const params = { TableName: DYNAMO_TABLE, Item: { email, cart } };
  try {
    await dynamo.put(params).promise();
  } catch (err) {
    console.error("💥 Dynamo put error:", err);
    throw err;
  }
}

// --------------------
// Routes
// --------------------
app.get("/api/health", (req, res) => {
  res.json({ status: "ok", region: AWS_REGION });
});

app.get("/api/products", async (req, res) => {
  try {
    console.log("Fetching products...");
    const response = await fetch("https://d2ff0bfou3vgl2.cloudfront.net/products.json");
    if (!response.ok) throw new Error(`Bad response: ${response.status}`);
    const data = await response.json();
    res.json(data);
  } catch (err) {
    console.error("❌ Product fetch error:", err);
    res.status(500).json({ error: "Failed to fetch products", details: err.message });
  }
});

app.get("/api/cart", authenticate, async (req, res) => {
  try {
    const cart = await getCart(req.email);
    res.json(cart);
  } catch (err) {
    res.status(500).json({ error: "Failed to read cart", details: err.message });
  }
});

app.post("/api/cart", authenticate, async (req, res) => {
  try {
    const { productId, name, price } = req.body;
    if (!productId) return res.status(400).json({ error: "Missing productId" });

    const current = await getCart(req.email);
    const existing = current.find((p) => String(p.productId) === String(productId));
    if (existing) {
      existing.quantity = (existing.quantity || 1) + 1;
    } else {
      current.push({ productId, name, price, quantity: 1 });
    }

    await putCart(req.email, current);
    res.json({ message: "Added to cart", cart: current });
  } catch (err) {
    console.error("💥 POST /api/cart error:", err);
    res.status(500).json({ error: "Failed to add to cart", details: err.message });
  }
});

app.delete("/api/cart/:productId", authenticate, async (req, res) => {
  try {
    const { productId } = req.params;
    if (!productId) return res.status(400).json({ error: "Missing productId param" });

    const current = await getCart(req.email);
    const filtered = current.filter((p) => String(p.productId) !== String(productId));

    if (filtered.length === current.length)
      return res.status(404).json({ error: "Item not found in cart" });

    await putCart(req.email, filtered);
    res.json({ message: "Item removed", cart: filtered });
  } catch (err) {
    console.error("💥 DELETE /api/cart error:", err);
    res.status(500).json({ error: "Failed to remove item", details: err.message });
  }
});

// --------------------
// Server start
// --------------------
const PORT = process.env.PORT || 4000;
app.listen(PORT, () => {
  console.log(`✅ Backend running on port ${PORT}`);
  console.table({
    DYNAMO_TABLE,
    AWS_REGION,
    COGNITO_USERPOOL_ID,
    COGNITO_CLIENT_ID,
  });
});
