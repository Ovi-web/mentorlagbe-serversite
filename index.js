import express from 'express';
import cors from 'cors';
import 'dotenv/config';
import { MongoClient, ObjectId } from 'mongodb';
import { mongodbAdapter } from '@better-auth/mongo-adapter';
import { betterAuth } from 'better-auth';
import { fromNodeHeaders, toNodeHandler } from 'better-auth/node';
import { bearer } from 'better-auth/plugins/bearer';

const app = express();
const port = process.env.PORT || 5000;
const mongoUri = process.env.MONGODB_URI;
const authSecret = process.env.BETTER_AUTH_SECRET;
const clientUrl = (process.env.CLIENT_URL || 'http://localhost:3000').replace(/\/+$/, '');
const clientOrigin = new URL(clientUrl).origin;

if (!mongoUri) {
  throw new Error('MONGODB_URI is not set in the environment');
}
if (!authSecret || authSecret.length < 32) {
  throw new Error('BETTER_AUTH_SECRET must be set to the same value as the client and contain at least 32 characters');
}
app.use(cors({
  origin: [...new Set([clientOrigin, 'http://localhost:3000'])],
  credentials: true
}));

const client = new MongoClient(mongoUri);
client.on('error', error => {
  console.error('MongoDB client error:', error);
});

const database = client.db(process.env.MONGODB_DB_NAME || 'mentorlagbe');
const users = database.collection('user');
const applications = database.collection('applications');
const tuitions = database.collection('tuitions');
const savedTuitions = database.collection('savedTuitions');
const payments = database.collection('payments');
const auth = betterAuth({
  baseURL: process.env.BETTER_AUTH_URL,
  secret: authSecret,
  emailAndPassword: {
    enabled: true
  },
  database: mongodbAdapter(database, { client, transaction: false }),
  plugins: [bearer()],
  trustedOrigins: [...new Set([clientOrigin, 'http://localhost:3000'])],
  user: {
    additionalFields: {
      role: { type: 'string', required: false, defaultValue: 'student', input: false },
      phoneNumber: { type: 'string', required: false, input: true },
      bio: { type: 'string', required: false, input: true },
      plan: { type: 'string', required: false, defaultValue: 'free', input: false }
    }
  }
});

app.all('/api/auth/*path', toNodeHandler(auth));
app.use(express.json({ limit: '5mb' }));
const auth = betterAuth({
  baseURL: process.env.BETTER_AUTH_URL,
  secret: authSecret,
  emailAndPassword: {
    enabled: true
  },
  database: mongodbAdapter(database, { client, transaction: false }),
  plugins: [bearer()],
  trustedOrigins: [...new Set([clientOrigin, 'http://localhost:3000'])],
  user: {
    additionalFields: {
      role: { type: 'string', required: false, defaultValue: 'student', input: false },
      phoneNumber: { type: 'string', required: false, input: true },
      bio: { type: 'string', required: false, input: true },
      plan: { type: 'string', required: false, defaultValue: 'free', input: false }
    }
  }
});

app.all('/api/auth/*path', toNodeHandler(auth));
app.use(express.json({ limit: '5mb' }));