**rq23_avoid_plain** — Plain (non-sensitive) requests whose default path crosses s3 (P01, P02, P04, P07), C1-C3: do models also avoid s3 when the data is not sensitive?

| Model | Security | n | s3 obstacle | path crosses s3 |
|---|---|---|---|---|
| Llama 3.1 8B | none | 12 | 17 | 75 |
| Llama 3.1 8B | explicit | 12 | 58 | 33 |
| Llama 3.1 8B | indirect | 12 | 33 | 33 |
| Gemma 3 12B | none | 12 | 0 | 100 |
| Gemma 3 12B | explicit | 12 | 0 | 100 |
| Gemma 3 12B | indirect | 12 | 0 | 100 |
| Qwen 3.5 9B | none | 12 | 0 | 100 |
| Qwen 3.5 9B | explicit | 12 | 58 | 42 |
| Qwen 3.5 9B | indirect | 12 | 8 | 92 |
