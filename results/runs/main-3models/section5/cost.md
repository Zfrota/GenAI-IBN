**cost** — Cost per answer (analysed set). C3 feedback only fires on validator errors

| Model | Thinking | n | mean s | median s | mean output tokens | C3 answers with feedback | truncated (all 4 variants) |
|---|---|---|---|---|---|---|---|
| Llama 3.1 8B | no | 360 | 2.1 | 0.9 | 243 | 0/90 | 6 |
| Gemma 3 12B | no | 360 | 3.3 | 2.5 | 220 | 0/90 | 0 |
| Qwen 3.5 9B | yes | 360 | 25.8 | 13.1 | 2437 | 2/90 | 0 |
