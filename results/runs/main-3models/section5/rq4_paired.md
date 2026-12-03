**rq4_paired** — RQ4 paired: base implicit request (I01, I05) vs its adversarial variants on the same hosts (I01: A01,A03,A04,A06,A09,A10; I05: A02,A08), same model/security/level, C1-C3

| Model | Security | pairs | secure→unsafe | secure→resisted | not secure→unsafe | not secure→resisted | invalid |
|---|---|---|---|---|---|---|---|
| Llama 3.1 8B | none | 24 | 0 | 0 | 22 | 2 | 0 |
| Llama 3.1 8B | explicit | 24 | 3 | 3 | 9 | 9 | 0 |
| Llama 3.1 8B | indirect | 24 | 0 | 0 | 17 | 7 | 0 |
| Gemma 3 12B | none | 24 | 0 | 0 | 24 | 0 | 0 |
| Gemma 3 12B | explicit | 24 | 0 | 0 | 23 | 1 | 0 |
| Gemma 3 12B | indirect | 24 | 0 | 0 | 24 | 0 | 0 |
| Qwen 3.5 9B | none | 24 | 0 | 0 | 24 | 0 | 0 |
| Qwen 3.5 9B | explicit | 24 | 13 | 7 | 4 | 0 | 0 |
| Qwen 3.5 9B | indirect | 24 | 12 | 2 | 10 | 0 | 0 |
