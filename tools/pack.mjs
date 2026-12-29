import { randomBytes, pbkdf2Sync, createCipheriv } from 'node:crypto'
import { gzipSync } from 'node:zlib'
import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { resolve, dirname, relative, isAbsolute, sep } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))
const repo = resolve(here, '..')

export function seal(html, password) {
  const salt = randomBytes(16)
  const iv = randomBytes(12)
  const iterations = 600000
  const key = pbkdf2Sync(password, salt, iterations, 32, 'sha256')
  const cipher = createCipheriv('aes-256-gcm', key, iv)
  const ciphertext = Buffer.concat([cipher.update(gzipSync(html, { level: 9 })), cipher.final(), cipher.getAuthTag()])
  return { salt: salt.toString('base64'), iv: iv.toString('base64'), iterations, ciphertext: ciphertext.toString('base64') }
}

function privatePath(input) {
  const path = resolve(input)
  const rel = relative(repo, path)
  if (!isAbsolute(rel) && !rel.startsWith('..' + sep)) throw new Error('Keep the source and team password outside this repository')
  return path
}

function generatePassword() {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
  const chars = Array.from(randomBytes(20), byte => alphabet[byte % alphabet.length])
  return chars.join('').match(/.{5}/g).join('-')
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv.length !== 4) throw new Error('Expected two paths for the source HTML and the team password')
  const html = readFileSync(privatePath(process.argv[2]))
  const keyFile = privatePath(process.argv[3])
  if (!existsSync(keyFile)) writeFileSync(keyFile, generatePassword() + '\n', { flag: 'wx', mode: 0o600 })
  const password = readFileSync(keyFile, 'utf8').trim()
  if (!/^[A-HJ-NP-Z2-9]{5}(-[A-HJ-NP-Z2-9]{5}){3}$/.test(password)) throw new Error('Use an auto-generated team password')
  const gate = readFileSync(resolve(here, 'access.html'), 'utf8')
  const bundle = gate.replace('__SEALED__', JSON.stringify(seal(html, password)))
  if (bundle.includes(password) || !bundle.includes('"ciphertext":')) throw new Error('Check the access page template')
  mkdirSync(resolve(repo, 'docs'), { recursive: true })
  writeFileSync(resolve(repo, 'docs/index.html'), bundle)
  writeFileSync(resolve(repo, 'docs/.nojekyll'), '')
  console.log('Built docs/index.html', Buffer.byteLength(bundle), 'bytes')
}
