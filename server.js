const express = require('express');
const crypto = require('crypto');
const axios = require('axios');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true, limit: '1mb' }));

const _SECRET_KEY = crypto
  .createHash('sha256')
  .update('BETVIP_ROBOT_KEY_V1_2025::SECURE_CHANNEL::998877')
  .digest();

const _UPSTREAM = {
  checkDevice: 'https://robotbetvip.online/api/check-device.php',
  verifyKey:   'https://robotbetvip.online/api/verify-key.php',
  txhu:        'https://robotbetvip.online/api/txhu.php',
  md5:         'https://robotbetvip.online/api/md5.php',
};

function _packSecurePayload(obj) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', _SECRET_KEY, iv);
  const plaintext = Buffer.from(JSON.stringify(obj), 'utf8');
  const enc = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    v: 1,
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    data: enc.toString('base64'),
  };
}

function _unpackSecurePayload(payload) {
  if (!payload || typeof payload !== 'object') {
    throw new Error('INVALID_PAYLOAD');
  }
  const iv = Buffer.from(payload.iv, 'base64');
  const tag = Buffer.from(payload.tag, 'base64');
  const enc = Buffer.from(payload.data, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', _SECRET_KEY, iv);
  decipher.setAuthTag(tag);
  const dec = Buffer.concat([decipher.update(enc), decipher.final()]);
  return JSON.parse(dec.toString('utf8'));
}

async function _postUpstream(url, bodyObj, extraHeaders = {}) {
  const resp = await axios.post(url, bodyObj, {
    timeout: 15000,
    headers: {
      'Content-Type': 'application/json',
      'User-Agent': 'BetVipRobotClient/1.0',
      ...extraHeaders,
    },
    validateStatus: () => true,
  });
  return {
    status: resp.status,
    data: resp.data,
  };
}

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('/index.html', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

// Bypass kiểm tra thiết bị: luôn trả về hợp lệ
app.post('/_v1/s/d', async (req, res) => {
  try {
    _unpackSecurePayload(req.body);
    return res.json(_packSecurePayload({
      ok: true,
      status: 200,
      data: {
        valid: true,
        active: true,
        bypass: true,
      },
    }));
  } catch (err) {
    return res.status(502).json(_packSecurePayload({
      ok: false,
      status: 502,
      data: { error: 'CONNECT_ERROR' },
    }));
  }
});

// Bypass xác thực key: luôn trả về key hợp lệ
app.post('/_v1/s/a', async (req, res) => {
  try {
    _unpackSecurePayload(req.body);
    return res.json(_packSecurePayload({
      ok: true,
      status: 200,
      data: {
        valid: true,
        status: 'active',
        plan: 'VIP',
        expires_at: 4102444800000,
      },
    }));
  } catch (err) {
    return res.status(502).json(_packSecurePayload({
      ok: false,
      status: 502,
      data: { error: 'CONNECT_ERROR' },
    }));
  }
});

app.post('/_v1/s/t', async (req, res) => {
  try {
    const reqData = _unpackSecurePayload(req.body);
    const up = await _postUpstream(_UPSTREAM.txhu, reqData);
    return res.json(_packSecurePayload({
      ok: up.status >= 200 && up.status < 300,
      status: up.status,
      data: up.data,
    }));
  } catch (err) {
    return res.status(502).json(_packSecurePayload({
      ok: false,
      status: 502,
      data: { error: 'CONNECT_ERROR' },
    }));
  }
});

app.post('/_v1/s/m', async (req, res) => {
  try {
    const reqData = _unpackSecurePayload(req.body);
    const up = await _postUpstream(_UPSTREAM.md5, reqData);
    return res.json(_packSecurePayload({
      ok: up.status >= 200 && up.status < 300,
      status: up.status,
      data: up.data,
    }));
  } catch (err) {
    return res.status(502).json(_packSecurePayload({
      ok: false,
      status: 502,
      data: { error: 'CONNECT_ERROR' },
    }));
  }
});

app.use((req, res) => {
  res.status(404).json({ error: 'NOT_FOUND' });
});

app.listen(PORT, () => {
  console.log(`Server listening on port ${PORT}`);
});
