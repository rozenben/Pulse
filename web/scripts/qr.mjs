// Prints a QR code of argv[2] in the terminal (scripts/review-public.sh).
import QRCode from "qrcode";
const text = process.argv[2];
if (!text) { console.error("usage: node scripts/qr.mjs <text>"); process.exit(2); }
console.log(await QRCode.toString(text, { type: "terminal", small: true }));
