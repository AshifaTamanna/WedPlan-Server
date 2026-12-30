import express from "express";
import cors from 'cors';
import { MongoClient } from 'mongodb';
import { betterAuth } from "better-auth";
import { toNodeHandler } from "better-auth/node";
import { mongodbAdapter } from "better-auth/adapters/mongodb";
import 'dotenv/config';

const app = express();

const port = process.env.PORT || 5000;
const {
  BETTER_AUTH_DB_URL,
  BETTER_AUTH_SECRET,
  BETTER_AUTH_URL,
} = process.env;

if (!BETTER_AUTH_DB_URL) {
  throw new Error('BETTER_AUTH_DB_URL must be set in the environment.');
}
if (!BETTER_AUTH_SECRET || !BETTER_AUTH_URL) {
  throw new Error('BETTER_AUTH_SECRET and BETTER_AUTH_URL must be set in the environment.');
}

const client = new MongoClient(BETTER_AUTH_DB_URL);
export async function connectToMongoDB() {
  await client.connect();
  console.log("You successfully connected to MongoDB!");
  return client;
}
const connectedClient = await connectToMongoDB();

const frontendUrl = process.env.FRONTEND_URL || "http://localhost:3000";
const auth = betterAuth({
  baseURL: BETTER_AUTH_URL,
  secret: BETTER_AUTH_SECRET,
  database: mongodbAdapter(connectedClient.db(), { client }),
  emailAndPassword: {
    enabled: true,
  },
  trustedOrigins: [frontendUrl],
  user: {
    additionalFields: {
      role: {
        type: ["customer", "vendor"],
        required: true,
        input: true,
      },
    },
  },
});

app.use(cors({ origin: frontendUrl, credentials: true }));
app.all("/api/auth/*splat", toNodeHandler(auth));
app.use(express.json());

app.get("/", (req, res) => {
  res.send("WedPlan Backend Server is Running!");
});

app.listen(port, () => {
  console.log(`WedPlan Server running on port ${port}`);
});
