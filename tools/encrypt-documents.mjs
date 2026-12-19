import { createCipheriv, randomBytes } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';

const [source, destination] = process.argv.slice(2);
const key = Buffer.from(process.env.APPLICATION_DOCUMENT_KEY || '', 'base64url');
if (!source || !destination || key.length !== 32) {
  throw new Error('Provide input PDF, output .bin, and APPLICATION_DOCUMENT_KEY (32 random bytes, base64url).');
}
const plain = await readFile(source);
if (plain.subarray(0, 5).toString('ascii') !== '%PDF-') throw new Error('Input is not a PDF');
const nonce = randomBytes(12);
const cipher = createCipheriv('aes-256-gcm', key, nonce);
const ciphertext = Buffer.concat([cipher.update(plain), cipher.final()]);
await writeFile(destination, Buffer.concat([Buffer.from('MPDOC2'), nonce, cipher.getAuthTag(), ciphertext]));
console.log(`Encrypted ${source} to ${destination}`);
