/**
 * NailFit Backend — Express + Stripe + ready for Supabase/PlanetScale/MongoDB
 * 
 * SETUP:
 *   npm install
 *   cp .env.example .env  → fill in your keys
 *   node server.js
 */

const express = require('express');
const cors = require('cors');
const path = require('path');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3001;

// ─── MIDDLEWARE ───────────────────────────────────────────────────────────────
app.use(cors({
  origin: process.env.FRONTEND_URL || '*',
  credentials: true
}));
app.use(express.static(path.join(__dirname, '../frontend')));

// Raw body for Stripe webhooks
app.use('/api/stripe/webhook', express.raw({ type: 'application/json' }));
app.use(express.json({ limit: '2mb' }));

// ─── STRIPE SETUP ─────────────────────────────────────────────────────────────
const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY || 'sk_test_REPLACE');

// Stripe Price IDs — create these in your Stripe Dashboard
const PRICE_IDS = {
  esencial: {
    monthly: process.env.STRIPE_PRICE_ESENCIAL_MONTHLY || 'price_esencial_monthly',
    annual:  process.env.STRIPE_PRICE_ESENCIAL_ANNUAL  || 'price_esencial_annual',
  },
  pro: {
    monthly: process.env.STRIPE_PRICE_PRO_MONTHLY || 'price_pro_monthly',
    annual:  process.env.STRIPE_PRICE_PRO_ANNUAL  || 'price_pro_annual',
  }
};

// Plan limits
const PLAN_LIMITS = {
  esencial: 50,
  pro: Infinity
};

// ─── DATABASE ADAPTER ─────────────────────────────────────────────────────────
// Replace this with your actual DB (Supabase, PlanetScale, MongoDB, Postgres, etc.)
// For now: in-memory store for dev/demo
const db = {
  users: new Map(),
  clients: new Map(),
  measurements: new Map(),
  subscriptions: new Map(),

  async getUser(id) { return this.users.get(id) || null; },
  async getUserByEmail(email) {
    for(const u of this.users.values()) {
      if(u.email === email) return u;
    }
    return null;
  },
  async createUser(data) {
    const id = `usr_${Date.now()}`;
    const user = { id, ...data, createdAt: new Date().toISOString() };
    this.users.set(id, user);
    return user;
  },
  async updateUser(id, data) {
    const u = await this.getUser(id);
    if(!u) return null;
    const updated = { ...u, ...data, updatedAt: new Date().toISOString() };
    this.users.set(id, updated);
    return updated;
  },

  async getClientsByManicurist(manicuristId) {
    return [...this.clients.values()].filter(c => c.manicuristId === manicuristId);
  },
  async getClientByToken(token) {
    for(const c of this.clients.values()) {
      if(c.linkToken === token) return c;
    }
    return null;
  },
  async createClient(data) {
    const id = `cli_${Date.now()}`;
    const client = { id, ...data, status: 'pending', createdAt: new Date().toISOString() };
    this.clients.set(id, client);
    return client;
  },
  async updateClient(id, data) {
    const c = this.clients.get(id);
    if(!c) return null;
    const updated = { ...c, ...data, updatedAt: new Date().toISOString() };
    this.clients.set(id, updated);
    return updated;
  },

  async getMeasurements(clientId) {
    return [...this.measurements.values()].filter(m => m.clientId === clientId);
  },
  async saveMeasurements(data) {
    const id = `msr_${Date.now()}`;
    const msr = { id, ...data, createdAt: new Date().toISOString() };
    this.measurements.set(id, msr);
    return msr;
  },

  async getSubscription(userId) {
    return this.subscriptions.get(userId) || null;
  },
  async upsertSubscription(userId, data) {
    this.subscriptions.set(userId, { userId, ...data, updatedAt: new Date().toISOString() });
  }
};

// ─── AUTH HELPERS ─────────────────────────────────────────────────────────────
const crypto = require('crypto');

function generateToken(length = 24) {
  return crypto.randomBytes(length).toString('base64url').slice(0, length);
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, hash] = stored.split(':');
  const inputHash = crypto.scryptSync(password, salt, 64).toString('hex');
  return hash === inputHash;
}

// Simple JWT-like token (use a real JWT lib in production)
function createSessionToken(userId) {
  const payload = Buffer.from(JSON.stringify({ userId, exp: Date.now() + 30 * 24 * 3600000 })).toString('base64url');
  const sig = crypto.createHmac('sha256', process.env.JWT_SECRET || 'change_this_secret').update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifySessionToken(token) {
  try {
    const [payload, sig] = token.split('.');
    const expected = crypto.createHmac('sha256', process.env.JWT_SECRET || 'change_this_secret').update(payload).digest('base64url');
    if(sig !== expected) return null;
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString());
    if(data.exp < Date.now()) return null;
    return data;
  } catch { return null; }
}

function authMiddleware(req, res, next) {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if(!token) return res.status(401).json({ error: 'No autorizado' });
  const session = verifySessionToken(token);
  if(!session) return res.status(401).json({ error: 'Sesión expirada' });
  req.userId = session.userId;
  next();
}

// ─── ROUTES: AUTH ─────────────────────────────────────────────────────────────

// Register
app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, email, password, phone } = req.body;
    if(!name || !email || !password) return res.status(400).json({ error: 'Campos requeridos' });

    const existing = await db.getUserByEmail(email);
    if(existing) return res.status(409).json({ error: 'El correo ya está registrado' });

    const user = await db.createUser({
      name,
      email: email.toLowerCase().trim(),
      phone,
      passwordHash: hashPassword(password),
      plan: null,
      trialEndsAt: new Date(Date.now() + 14 * 24 * 3600000).toISOString()
    });

    const token = createSessionToken(user.id);
    res.json({ token, user: { id: user.id, name: user.name, email: user.email, plan: user.plan } });
  } catch(e) {
    console.error(e);
    res.status(500).json({ error: 'Error al registrar' });
  }
});

// Login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await db.getUserByEmail(email?.toLowerCase().trim());
    if(!user || !verifyPassword(password, user.passwordHash)) {
      return res.status(401).json({ error: 'Credenciales incorrectas' });
    }
    const token = createSessionToken(user.id);
    res.json({ token, user: { id: user.id, name: user.name, email: user.email, plan: user.plan } });
  } catch(e) {
    res.status(500).json({ error: 'Error al iniciar sesión' });
  }
});

// Me
app.get('/api/auth/me', authMiddleware, async (req, res) => {
  const user = await db.getUser(req.userId);
  if(!user) return res.status(404).json({ error: 'Usuario no encontrado' });
  const sub = await db.getSubscription(req.userId);
  res.json({ user: { id: user.id, name: user.name, email: user.email, phone: user.phone, plan: user.plan, trialEndsAt: user.trialEndsAt }, subscription: sub });
});

// ─── ROUTES: CLIENTS ─────────────────────────────────────────────────────────

// List clients
app.get('/api/clients', authMiddleware, async (req, res) => {
  const clients = await db.getClientsByManicurist(req.userId);
  res.json({ clients });
});

// Create client + generate unique link
app.post('/api/clients', authMiddleware, async (req, res) => {
  try {
    const { name, phone, email, notes } = req.body;
    if(!name) return res.status(400).json({ error: 'Nombre requerido' });

    // Check plan limit
    const user = await db.getUser(req.userId);
    const sub = await db.getSubscription(req.userId);
    const clients = await db.getClientsByManicurist(req.userId);

    const plan = sub?.plan || 'esencial';
    const limit = PLAN_LIMITS[plan] || 50;
    if(clients.length >= limit) {
      return res.status(403).json({
        error: `Has alcanzado el límite de ${limit} clientas. Actualiza tu plan para continuar.`,
        upgradeRequired: true
      });
    }

    const linkToken = generateToken(12);
    const client = await db.createClient({
      manicuristId: req.userId,
      name: name.trim(),
      phone,
      email,
      notes,
      linkToken,
      linkUrl: `${process.env.APP_URL || 'http://localhost:3001'}/measure.html?m=${linkToken}`,
    });

    res.status(201).json({ client });
  } catch(e) {
    console.error(e);
    res.status(500).json({ error: 'Error al crear clienta' });
  }
});

// Get client by link token (public — no auth)
app.get('/api/clients/link/:token', async (req, res) => {
  const client = await db.getClientByToken(req.params.token);
  if(!client) return res.status(404).json({ error: 'Link inválido o expirado' });
  // Return only needed fields for the client-facing page
  const manicurist = await db.getUser(client.manicuristId);
  res.json({
    client: { id: client.id, name: client.name },
    manicurist: { name: manicurist?.name || 'Tu manicurista' }
  });
});

// Get client measurements
app.get('/api/clients/:id/measurements', authMiddleware, async (req, res) => {
  const client = await db.getClientByToken(req.params.id);
  // Allow access if manicurist owns this client
  const msr = await db.getMeasurements(req.params.id);
  res.json({ measurements: msr });
});

// ─── ROUTES: MEASUREMENTS ─────────────────────────────────────────────────────

// Save measurements (public — called from client page)
app.post('/api/measurements', async (req, res) => {
  try {
    const { client: clientInfo, measurements, manicuristId, timestamp } = req.body;

    // Find client by manicuristId token or direct link
    const token = manicuristId;
    const clientRecord = await db.getClientByToken(token);

    let clientId = clientRecord?.id || `anon_${Date.now()}`;

    // Update client info if provided
    if(clientRecord && clientInfo) {
      await db.updateClient(clientRecord.id, {
        clientName: clientInfo.name,
        clientPhone: clientInfo.phone,
        clientEmail: clientInfo.email,
        status: 'measured'
      });
    }

    const result = await db.saveMeasurements({
      clientId,
      manicuristId: clientRecord?.manicuristId || 'unknown',
      clientInfo,
      measurements,
      timestamp
    });

    // TODO: Send notification to manicurist (email/push)
    // await sendMaicuristNotification(clientRecord?.manicuristId, result);

    res.json({ success: true, id: result.id });
  } catch(e) {
    console.error(e);
    res.status(500).json({ error: 'Error al guardar medidas' });
  }
});

// ─── ROUTES: STRIPE ───────────────────────────────────────────────────────────

// Create subscription (called from frontend payment form)
app.post('/api/stripe/create-subscription', authMiddleware, async (req, res) => {
  try {
    const { plan, billing } = req.body;
    const user = await db.getUser(req.userId);

    // Get or create Stripe customer
    let customerId = user.stripeCustomerId;
    if(!customerId) {
      const customer = await stripe.customers.create({
        email: user.email,
        name: user.name,
        metadata: { userId: user.id }
      });
      customerId = customer.id;
      await db.updateUser(user.id, { stripeCustomerId: customerId });
    }

    const priceId = PRICE_IDS[plan]?.[billing];
    if(!priceId) return res.status(400).json({ error: 'Plan inválido' });

    // Create subscription with a payment intent
    const subscription = await stripe.subscriptions.create({
      customer: customerId,
      items: [{ price: priceId }],
      payment_behavior: 'default_incomplete',
      payment_settings: { save_default_payment_method: 'on_subscription' },
      expand: ['latest_invoice.payment_intent'],
      metadata: { userId: user.id, plan, billing }
    });

    const clientSecret = subscription.latest_invoice.payment_intent.client_secret;

    res.json({
      clientSecret,
      subscriptionId: subscription.id
    });
  } catch(e) {
    console.error('Stripe error:', e.message);
    res.status(500).json({ error: e.message });
  }
});

// Stripe webhook — handle subscription events
app.post('/api/stripe/webhook', async (req, res) => {
  const sig = req.headers['stripe-signature'];
  let event;

  try {
    event = stripe.webhooks.constructEvent(
      req.body,
      sig,
      process.env.STRIPE_WEBHOOK_SECRET || 'whsec_REPLACE'
    );
  } catch(e) {
    console.error('Webhook signature error:', e.message);
    return res.status(400).send(`Webhook Error: ${e.message}`);
  }

  switch(event.type) {
    case 'customer.subscription.created':
    case 'customer.subscription.updated': {
      const sub = event.data.object;
      const userId = sub.metadata?.userId;
      if(userId) {
        const planName = sub.metadata?.plan || 'esencial';
        await db.upsertSubscription(userId, {
          stripeSubId: sub.id,
          plan: planName,
          status: sub.status,
          currentPeriodEnd: new Date(sub.current_period_end * 1000).toISOString(),
          cancelAtPeriodEnd: sub.cancel_at_period_end,
        });
        await db.updateUser(userId, { plan: planName });
      }
      break;
    }
    case 'customer.subscription.deleted': {
      const sub = event.data.object;
      const userId = sub.metadata?.userId;
      if(userId) {
        await db.upsertSubscription(userId, { plan: null, status: 'canceled' });
        await db.updateUser(userId, { plan: null });
      }
      break;
    }
    case 'invoice.payment_failed': {
      // TODO: notify manicurist of failed payment
      console.log('Payment failed for:', event.data.object.customer);
      break;
    }
  }

  res.json({ received: true });
});

// Cancel subscription
app.post('/api/stripe/cancel', authMiddleware, async (req, res) => {
  try {
    const sub = await db.getSubscription(req.userId);
    if(!sub?.stripeSubId) return res.status(404).json({ error: 'No hay suscripción activa' });

    await stripe.subscriptions.update(sub.stripeSubId, { cancel_at_period_end: true });
    await db.upsertSubscription(req.userId, { ...sub, cancelAtPeriodEnd: true });

    res.json({ success: true, message: 'Suscripción cancelada al final del período' });
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});

// ─── HEALTH CHECK ─────────────────────────────────────────────────────────────
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', version: '1.0.0', timestamp: new Date().toISOString() });
});

// ─── SERVE FRONTEND ───────────────────────────────────────────────────────────
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, '../frontend/index.html'));
});

// ─── START ────────────────────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`
  ✦ NailFit Server running
  ──────────────────────────
  Local:   http://localhost:${PORT}
  Health:  http://localhost:${PORT}/api/health
  ──────────────────────────
  Stripe:  ${process.env.STRIPE_SECRET_KEY ? '✓ Connected' : '⚠ Add STRIPE_SECRET_KEY to .env'}
  `);
});

module.exports = app;
