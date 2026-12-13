import QRCode from 'qrcode';
import jsQR from 'jsqr';

/** Render and decode QR locally; no service or network upload. */
export async function renderQr(text: string): Promise<string> {
  return QRCode.toDataURL(text, { errorCorrectionLevel: 'L', margin: 1, width: 600 });
}

export async function decodeQrFile(file: File): Promise<string> {
  if (!file.type.startsWith('image/') || file.size > 6_000_000) throw new Error('INVALID_QR_IMAGE');
  const bitmap = await createImageBitmap(file);
  try {
    if (!bitmap.width || !bitmap.height || bitmap.width * bitmap.height > 16_000_000) throw new Error('INVALID_QR_IMAGE');
    const canvas = document.createElement('canvas'); canvas.width = bitmap.width; canvas.height = bitmap.height;
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    if (!ctx) throw new Error('QR_DECODER_UNAVAILABLE');
    ctx.drawImage(bitmap, 0, 0);
    const image = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const result = jsQR(image.data, image.width, image.height);
    if (!result) throw new Error('QR_NOT_DETECTED');
    return result.data;
  } finally { bitmap.close(); }
}
