(function () {
  const ZXING_SRC = 'https://cdn.jsdelivr.net/npm/@zxing/library@0.20.0/umd/index.min.js';
  const ZXING_INTEGRITY = 'sha384-DOP3OlIzNeWpufSZMxZihUYSqCAZFirsVmSAVg8ItvU9ac1FcQF6ZHjQ9CbCznNS';
  let readerPromise = null;

  function ensureCodeReader() {
    if (window.ZXing?.BrowserQRCodeReader) return Promise.resolve(window.ZXing);
    if (!readerPromise) {
      readerPromise = new Promise((resolve, reject) => {
        const script = document.createElement('script');
        script.id = 'zxing-script';
        script.src = ZXING_SRC;
        script.integrity = ZXING_INTEGRITY;
        script.crossOrigin = 'anonymous';
        const timeout = setTimeout(fail, 10000);
        function fail() {
          clearTimeout(timeout);
          script.onload = script.onerror = null;
          script.remove();
          readerPromise = null;
          reject(new Error('ZXing 加载失败'));
        }
        script.onload = () => {
          if (!window.ZXing?.BrowserQRCodeReader) return fail();
          clearTimeout(timeout);
          resolve(window.ZXing);
        };
        script.onerror = fail;
        document.head.appendChild(script);
      });
    }
    return readerPromise;
  }

  function readImage(ZXing, image) {
    const width = image.naturalWidth || image.videoWidth;
    const height = image.naturalHeight || image.videoHeight;
    if (!width || !height) return '';
    // 截图与相机照片的像素密度不同，先原尺寸读取，失败后换一个尺寸重试。
    const canvas = document.createElement('canvas');
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    const longest = Math.max(width, height);
    for (const size of [Math.min(longest, 2048), 512, 384]) {
      canvas.width = Math.round(width * size / longest);
      canvas.height = Math.round(height * size / longest);
      ctx.drawImage(image, 0, 0, canvas.width, canvas.height);
      const pixels = new ZXing.HTMLCanvasElementLuminanceSource(canvas);
      const bitmap = new ZXing.BinaryBitmap(new ZXing.HybridBinarizer(pixels));
      // 导出的纯二维码图片不需要定位图案检测。照片先走常规识别。
      const hints = [ZXing.DecodeHintType.TRY_HARDER];
      if (!image.videoWidth) hints.push(ZXing.DecodeHintType.PURE_BARCODE);
      for (const hint of hints) {
        try {
          const result = new ZXing.QRCodeReader().decode(bitmap, new Map([[hint, true]]));
          return (result?.getText?.() || result?.text || '').trim();
        } catch {
          // 识别失败后尝试下一种模式或尺寸。
        }
      }
    }
    return '';
  }

  window.TotpQrReader = { load: ensureCodeReader, readImage };
})();
