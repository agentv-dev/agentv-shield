# TLS inspection FAQ

**Why does AgentV Shield need a certificate authority?**
LLM traffic is encrypted. To read the model name, token counts and the secrets an agent might send, the local gateway has to decrypt it, and that needs a certificate the agent trusts. Without it the gateway still sees where traffic goes, how much is sent and when (metadata only).

**What exactly is installed?**
`agentv ca install` adds one certificate, created on your computer, to your **user** trust store (not the machine's). Its private key never leaves your computer and is encrypted with a key in your OS keystore.

**Can it be used to read my bank or email traffic?**
No. The certificate carries critical *name constraints*: TLS clients refuse any certificate it signs for a domain outside the list of LLM providers (`api.anthropic.com`, `api.openai.com`, Azure OpenAI, GitHub Copilot, OpenRouter, Mistral, Groq, and a few others). `agentv ca status` shows the list. Even the gateway itself only decrypts those domains; everything else passes through untouched.

**Do I have to install it in the OS?**
Not for most agents. Node, Python and Go tools can trust it through `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE` or `REQUESTS_CA_BUNDLE`, which `agentv setup env` and `setup claude-code --gateway` set for the agent alone.

**What about certificate pinning?**
If an app pins its certificates (or does not trust the CA), it rejects the gateway's certificate. The gateway notices, passes that host through untouched for a while and records metadata only; the event is marked as metadata-only. To make that permanent for a domain, add it to `gateway_bypass` in `config.yaml`.

**How do I undo it?**
`agentv ca uninstall` removes the certificate; `agentv uninstall` removes it along with everything else. `agentv ca rotate` creates a new one.

**Does it slow streaming down?**
The gateway forwards streamed responses as they arrive and parses a copy; it adds no buffering delay.
