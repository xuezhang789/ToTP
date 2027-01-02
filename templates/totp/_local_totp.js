  const base32Map = {};
  'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.split('').forEach((ch, idx) => {
    base32Map[ch] = idx;
  });

  function decodeBase32(str) {
    const clean = (str || '').toUpperCase().replace(/=+$/, '');
    const bytes = [];
    let bits = 0;
    let value = 0;
    for (let i = 0; i < clean.length; i += 1) {
      const char = clean[i];
      if (!(char in base32Map)) {
        continue;
      }
      value = (value << 5) | base32Map[char];
      bits += 5;
      if (bits >= 8) {
        bytes.push((value >>> (bits - 8)) & 0xff);
        bits -= 8;
      }
    }
    return new Uint8Array(bytes);
  }

  async function calculateTOTP(secretBytes, digits, period, epochSeconds, algorithm = 'SHA1') {
    const hash = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' }[algorithm];
    if (!hash) throw new Error('不支持此验证码算法');
    const counter = Math.floor(epochSeconds / period);
    const counterBytes = new ArrayBuffer(8);
    const view = new DataView(counterBytes);
    const high = Math.floor(counter / 0x100000000);
    const low = counter & 0xffffffff;
    view.setUint32(0, high);
    view.setUint32(4, low);

    const key = await crypto.subtle.importKey(
      'raw',
      secretBytes,
      { name: 'HMAC', hash },
      false,
      ['sign']
    );
    const signature = await crypto.subtle.sign('HMAC', key, counterBytes);
    const hmac = new Uint8Array(signature);
    const offset = hmac[hmac.length - 1] & 0x0f;
    const binary = ((hmac[offset] & 0x7f) << 24)
      | ((hmac[offset + 1] & 0xff) << 16)
      | ((hmac[offset + 2] & 0xff) << 8)
      | (hmac[offset + 3] & 0xff);
    const otp = String(binary % (10 ** digits)).padStart(digits, '0');
    const remaining = period - (epochSeconds % period);
    return { otp, remaining };
  }
