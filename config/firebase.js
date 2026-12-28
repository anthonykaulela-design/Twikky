const fs = require('fs');
const { initializeApp, getApps, cert } = require('firebase-admin/app');
const { getMessaging } = require('firebase-admin/messaging');

const SECRET_FILE_PATH = '/etc/secrets/firebase-service-account.json';

function getServiceAccount() {
  if (fs.existsSync(SECRET_FILE_PATH)) {
    return JSON.parse(fs.readFileSync(SECRET_FILE_PATH, 'utf8'));
  }

  if (process.env.FIREBASE_SERVICE_ACCOUNT) {
    const parsed = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT);
    if (typeof parsed.private_key === 'string') {
      parsed.private_key = parsed.private_key.replace(/\\n/g, '\n');
    }
    return parsed;
  }

  throw new Error('Firebase credentials not found (missing secret file and FIREBASE_SERVICE_ACCOUNT).');
}

const app = getApps().length
  ? getApps()[0]
  : initializeApp({ credential: cert(getServiceAccount()) });

const messaging = getMessaging(app);

const sendPushNotification = async (tokens, title, body, data = {}) => {
  if (!tokens || tokens.length === 0) return;

  const message = {
    notification: { title, body },
    data: Object.fromEntries(
      Object.entries(data).map(([k, v]) => [k, String(v)])
    ),
    tokens,
  };

  try {
    return await messaging.sendEachForMulticast(message);
  } catch (err) {
    console.error('FCM Notification Error:', err.message);
  }
};

module.exports = { app, messaging, sendPushNotification };