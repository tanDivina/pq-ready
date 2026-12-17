import crypto from 'node:crypto';
test('rsa', () => {
  const k = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
});
