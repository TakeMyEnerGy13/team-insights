import { test } from 'node:test'
import { strict as assert } from 'node:assert'
import { createDecipheriv, pbkdf2Sync } from 'node:crypto'
import { gunzipSync } from 'node:zlib'
import { seal } from './pack.mjs'

const password = 'example password'
const text = '<h1>Проверка</h1>'
const decode = s => Buffer.from(s, 'base64')
const open = (data, input) => {
  const key = pbkdf2Sync(input, decode(data.salt), data.iterations, 32, 'sha256')
  const cipher = createDecipheriv('aes-256-gcm', key, decode(data.iv))
  const payload = decode(data.ciphertext)
  cipher.setAuthTag(payload.subarray(-16))
  return gunzipSync(Buffer.concat([cipher.update(payload.subarray(0, -16)), cipher.final()])).toString()
}
const payload = seal(text, password)

test('round trip and fresh parameters', () => {
  assert.equal(open(payload, password), text)
  const copy = seal(text, password)
  assert.notEqual(copy.ciphertext, payload.ciphertext)
  assert.notEqual(copy.salt, payload.salt)
  assert.notEqual(copy.iv, payload.iv)
})

test('wrong password is rejected', () => {
  assert.throws(() => open(payload, 'incorrect'))
})

test('altered content is rejected', () => {
  const bytes = decode(payload.ciphertext)
  bytes[0] ^= 1
  assert.throws(() => open({...payload, ciphertext: bytes.toString('base64')}, password))
})
