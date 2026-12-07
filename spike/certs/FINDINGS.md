# k3s on P-384 keys

Question: can k3s v1.37.3+k3s1 run with no P-256 or Curve25519 key in its PKI, after the December 2026 reports that 256-bit curves may be weaker than thought?

Pass: every certificate under `server/tls` and `agent/` and the live 6443 and 10250 endpoints use P-384, the cluster stays Ready across restarts. Fail: any P-256 key k3s brings back on its own.

Result: pass, with the server issuing its own leaf certificates.

## What k3s does

- It has no key type setting. New keys come from dynamiclistener, ECDSA P-256. The service account key is RSA 2048.
- It reuses CA keys, the service account key and every agent key it finds on disk (`LoadOrGenerateKeyFile(path, false)`).
- It does not reuse server leaf keys. `createClientCertKey` forces a new key whenever it writes a certificate, at first start and when one has under 120 days left (`CertificateRenewDays`). Seeded leaf keys were replaced with P-256.
- It keeps a leaf certificate that exists, is valid for more than 120 days and has the expected subject and SANs.
- The 6443 serving certificate lives in `server/tls/dynamic-cert.json` and the `kube-system/k3s-serving` secret. dynamiclistener reuses the key it finds there, and the file wins over the secret at start.

## What worked

1. Before the first start, write P-384 keys at every CA key path, `service.key`, `service.current.key`, and on agents at every `agent/*.key`.
2. Start k3s once, stop it, re-issue every server leaf with a new P-384 key and the same subject, SANs, usages and validity, signed by its CA (`reissue.go`). Do the same for the certificate in `dynamic-cert.json`, and put it in the `k3s-serving` secret.
3. Start k3s again.

After that, 26 of 26 certificates are P-384, signed with ecdsa-with-SHA384. 6443, both kubelets' 10250 and the agent's client certificates are P-384. Service account tokens are ES384. Two more restarts changed nothing.

## What the server has to own

- Seeding the keys before k3s first starts, on the server and in `scav join` on agents.
- Re-issuing server leaves before k3s's 120-day window, at every start when one has under 150 days left. Otherwise k3s renews them itself with P-256 keys.
- Never running `k3s certificate rotate`, which forces new P-256 keys.

## Not tested

- dynamiclistener renewing the 6443 certificate while running. Its code reuses the stored key.
- The TLS key exchange group. Go 1.27 prefers X25519MLKEM768, a hybrid with ML-KEM.

## Outside our control

The tailnet. WireGuard and Tailscale's Noise protocol use Curve25519, and only a Tailscale release can change that. Headscale follows it.
