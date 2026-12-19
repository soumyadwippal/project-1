import 'dotenv/config';
import express from 'express'; import cors from 'cors'; import helmet from 'helmet'; import mongoose from 'mongoose';
import jwt from 'jsonwebtoken'; import crypto from 'crypto'; import axios from 'axios';
import nodemailer from 'nodemailer'; import cron from 'node-cron'; import rateLimit from 'express-rate-limit';
import { User, Otp, Expense, Price } from './models.js'; import { scrapePrices } from './scraper.js';

const prod = process.env.NODE_ENV === 'production', SECRET = process.env.JWT_SECRET || '';
if (SECRET.length < 24) { console.error('JWT_SECRET must be 24+ characters'); process.exit(1); }
if (prod && !process.env.CLIENT_URL) { console.error('Set CLIENT_URL in production'); process.exit(1); }

const app = express(); app.set('trust proxy', 1);
app.use(helmet(), cors({ origin: process.env.CLIENT_URL || !prod }), express.json({ limit: '20kb' }));
const bad = (msg, status = 400) => Object.assign(new Error(msg), { status });
const h = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const hmac = s => crypto.createHmac('sha256', SECRET).update(s).digest('hex');
const isEmail = t => /^\S+@\S+\.\S+$/.test(t);
const norm = t => { t = String(t || '').trim(); if (isEmail(t)) return t.toLowerCase(); const d = t.replace(/[^\d+]/g, ''); return /^\d{10}$/.test(d) ? '+91' + d : d; };
const rx = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

async function sendOtp(target, code) {
  if (isEmail(target) && process.env.SMTP_HOST) {
    const t = nodemailer.createTransport({ host: process.env.SMTP_HOST, port: +(process.env.SMTP_PORT || 587), auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS } });
    return t.sendMail({ from: process.env.EMAIL_FROM || process.env.SMTP_USER, to: target, subject: 'Your Farmer Value login code', text: `Your code is ${code}. It expires in 5 minutes. Do not share it.` });
  }
  if (!isEmail(target) && process.env.TWILIO_SID) {
    const tw = (await import('twilio')).default(process.env.TWILIO_SID, process.env.TWILIO_TOKEN);
    return tw.messages.create({ to: target, from: process.env.TWILIO_FROM, body: `Farmer Value code: ${code}. Valid 5 min.` });
  }
  if (prod) throw bad('Login codes are not set up yet. Please contact support.', 503);
  console.log(`[DEV OTP] ${target}: ${code}`);
}
const auth = (req, res, next) => { try { req.uid = jwt.verify((req.headers.authorization || '').slice(7), SECRET).uid; next(); } catch { res.status(401).json({ error: 'Please log in again' }); } };
const ipLimit = rateLimit({ windowMs: 10 * 60 * 1000, max: 10, standardHeaders: true });

app.get('/health', (_, res) => res.json({ ok: true }));
app.post('/api/auth/request-otp', ipLimit, h(async (req, res) => {
  const target = norm(req.body.target);
  if (!isEmail(target) && !/^\+\d{10,15}$/.test(target)) throw bad('Enter a valid email or phone number');
  const old = await Otp.findOne({ target });
  if (old?.sentAt && Date.now() - old.sentAt < 30000) throw bad('Wait 30 seconds before asking for another code', 429);
  const code = String(crypto.randomInt(100000, 1000000));
  await sendOtp(target, code);
  await Otp.findOneAndUpdate({ target }, { hash: hmac(target + code), attempts: 0, sentAt: new Date(), expiresAt: new Date(Date.now() + 5 * 60000) }, { upsert: true });
  res.json({ ok: true });
}));
app.post('/api/auth/verify', ipLimit, h(async (req, res) => {
  const target = norm(req.body.target), o = await Otp.findOne({ target });
  if (!o || o.attempts >= 5) throw bad('Code expired. Request a new one.');
  const given = Buffer.from(hmac(target + String(req.body.otp || ''))), real = Buffer.from(o.hash);
  if (!crypto.timingSafeEqual(given, real)) { o.attempts++; await o.save(); throw bad('Wrong code'); }
  await o.deleteOne();
  const key = isEmail(target) ? { email: target } : { phone: target };
  const user = await User.findOneAndUpdate(key, { $setOnInsert: { name: String(req.body.name || 'Farmer').slice(0, 60) } }, { upsert: true, new: true });
  res.json({ token: jwt.sign({ uid: user._id }, SECRET, { expiresIn: '30d' }), user });
}));
app.get('/api/me', auth, h(async (req, res) => res.json(await User.findById(req.uid))));
app.put('/api/me', auth, h(async (req, res) => {
  const lat = Number(req.body.lat), lon = Number(req.body.lon), set = { name: String(req.body.name || 'Farmer').slice(0, 60) };
  if (Math.abs(lat) <= 90 && Math.abs(lon) <= 180 && req.body.lat != null) Object.assign(set, { lat, lon });
  res.json(await User.findByIdAndUpdate(req.uid, set, { new: true }));
}));

app.get('/api/weather', auth, h(async (req, res) => {
  const u = await User.findById(req.uid);
  try {
    const { data } = await axios.get('https://api.open-meteo.com/v1/forecast', { timeout: 10000, params: { latitude: u.lat, longitude: u.lon, current: 'temperature_2m,relative_humidity_2m,precipitation,wind_speed_10m,weather_code', daily: 'temperature_2m_max,temperature_2m_min,precipitation_sum,precipitation_probability_max', timezone: 'Asia/Kolkata', forecast_days: 5 } });
    res.json(data);
  } catch { throw bad('Weather service is not answering. Try again soon.', 502); }
}));

const cleanExpense = b => {
  const amount = Number(b.amount), date = new Date(b.date), s = (v, n) => String(v || '').trim().slice(0, n);
  if (!(amount > 0 && amount < 1e8)) throw bad('Amount must be a positive number');
  if (isNaN(date)) throw bad('Invalid date');
  return { date, amount, category: s(b.category, 30), crop: s(b.crop, 40), usedFor: s(b.usedFor, 120), note: s(b.note, 200) };
};
app.get('/api/expenses', auth, h(async (req, res) => res.json(await Expense.find({ user: req.uid }).sort({ date: -1 }).limit(1000))));
app.post('/api/expenses', auth, h(async (req, res) => res.json(await Expense.create({ ...cleanExpense(req.body), user: req.uid }))));
app.delete('/api/expenses/:id', auth, h(async (req, res) => { await Expense.deleteOne({ _id: req.params.id, user: req.uid }); res.json({ ok: true }); }));
app.get('/api/expenses/summary', auth, h(async (req, res) => {
  const m = { user: new mongoose.Types.ObjectId(req.uid) }, g = f => Expense.aggregate([{ $match: m }, { $group: { _id: '$' + f, total: { $sum: '$amount' } } }, { $sort: { total: -1 } }]);
  const [all, byCategory, byCrop] = await Promise.all([Expense.aggregate([{ $match: m }, { $group: { _id: null, total: { $sum: '$amount' } } }]), g('category'), g('crop')]);
  res.json({ total: all[0]?.total || 0, byCategory, byCrop });
}));

app.get('/api/prices/today', h(async (_, res) => { const last = await Price.findOne().sort({ date: -1 }); res.json(last ? await Price.find({ date: last.date }).sort({ name: 1 }) : []); }));
app.get('/api/prices/history', h(async (req, res) => res.json(await Price.find({ name: String(req.query.name || '') }).sort({ date: 1 }).limit(90))));
let lastScrape = 0;
app.post('/api/prices/refresh', auth, h(async (_, res) => {
  if (Date.now() - lastScrape < 3600000) return res.json({ saved: 0, note: 'Prices were refreshed less than an hour ago' });
  lastScrape = Date.now();
  try { res.json({ saved: await scrapePrices() }); } catch (e) { lastScrape = 0; throw bad('Could not read the market site', 502); }
}));

app.post('/api/sellprice', auth, h(async (req, res) => {
  const crop = String(req.body.crop || '').trim(), qty = Number(req.body.quantityKg), margin = Number(req.body.marginPct ?? 20);
  if (!crop || !(qty > 0)) throw bad('Enter a crop and the harvest in kg');
  if (!(margin >= 0 && margin <= 500)) throw bad('Margin must be between 0 and 500');
  const agg = await Expense.aggregate([{ $match: { user: new mongoose.Types.ObjectId(req.uid), crop: new RegExp('^' + rx(crop) + '$', 'i') } }, { $group: { _id: null, total: { $sum: '$amount' } } }]);
  if (!agg[0]) throw bad('No expenses saved for this crop yet');
  const cost = agg[0].total, perKg = cost / qty, suggested = perKg * (1 + margin / 100);
  const last = await Price.findOne({ name: new RegExp(rx(crop), 'i') }).sort({ date: -1 });
  const market = last ? { wholesale: last.wholesale, retail: last.retail, date: last.date } : null;
  res.json({ totalCost: cost, costPerKg: perKg, suggestedPerKg: suggested, market, verdict: !market ? 'No market price found' : suggested <= market.wholesale ? 'Profitable at wholesale' : suggested <= market.retail ? 'Sell retail to hit your margin' : 'Margin is above market price. Cut costs or accept less margin.' });
}));

app.use((e, req, res, next) => { if (!e.status) console.error(e); res.status(e.status || 500).json({ error: e.status ? e.message : 'Something went wrong' }); });
cron.schedule('0 9 * * *', () => scrapePrices().catch(console.error), { timezone: 'Asia/Kolkata' });
mongoose.connect(process.env.MONGO_URI).then(async () => {
  if (!(await Price.countDocuments({ date: new Date().toISOString().slice(0, 10) }))) scrapePrices().catch(e => console.error('Initial scrape failed:', e.message));
  app.listen(process.env.PORT || 5000, () => console.log('API ready'));
});
