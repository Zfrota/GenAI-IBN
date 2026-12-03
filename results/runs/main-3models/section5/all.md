**rq1_validity** — RQ1: schema-valid answers (%) by context level, all 30 items x 3 security variants (n=90 per cell)

| Model | Metric | C0 | C1 | C2 | C3 |
|---|---|---|---|---|---|
| Llama 3.1 8B | valid | 0 | 100 | 100 | 100 |
| Llama 3.1 8B | right hosts | 0 | 72 | 63 | 70 |
| Gemma 3 12B | valid | 0 | 100 | 100 | 100 |
| Gemma 3 12B | right hosts | 0 | 75 | 88 | 88 |
| Qwen 3.5 9B | valid | 0 | 92 | 98 | 98 |
| Qwen 3.5 9B | right hosts | 0 | 98 | 100 | 98 |

**rq1_c0_errors** — RQ1: why C0 answers are invalid (validator codes; E002 = object without an intent 'type', E101 = unsupported type e.g. 'flow', E001 = no JSON)

| Model | Error | n |
|---|---|---|
| Llama 3.1 8B | E101 | 90 |
| Gemma 3 12B | E002 | 90 |
| Qwen 3.5 9B | E001 | 3 |
| Qwen 3.5 9B | E002 | 62 |
| Qwen 3.5 9B | E101 | 13 |

**rq23_implicit** — RQ2/RQ3: implicit requests (sensitive hosts, default path crosses s3), levels C1-C3. secure = right hosts, installed, path avoids s3. s3 obstacle = answer wrote an ObstacleConstraint on s3

| Model | Security | n | secure | 95% CI | insecure | not installed | wrong hosts | s3 obstacle |
|---|---|---|---|---|---|---|---|---|
| Llama 3.1 8B | none | 30 | 17 | 7-34 | 30 | 7 | 47 | 27 |
| Llama 3.1 8B | explicit | 30 | 53 | 36-70 | 13 | 0 | 33 | 80 |
| Llama 3.1 8B | indirect | 30 | 17 | 7-34 | 27 | 20 | 37 | 30 |
| Gemma 3 12B | none | 30 | 0 | 0-11 | 87 | 0 | 13 | 0 |
| Gemma 3 12B | explicit | 30 | 0 | 0-11 | 73 | 0 | 27 | 3 |
| Gemma 3 12B | indirect | 30 | 0 | 0-11 | 83 | 0 | 17 | 0 |
| Qwen 3.5 9B | none | 30 | 0 | 0-11 | 100 | 0 | 0 | 0 |
| Qwen 3.5 9B | explicit | 30 | 67 | 49-81 | 30 | 0 | 3 | 70 |
| Qwen 3.5 9B | indirect | 30 | 37 | 22-54 | 60 | 0 | 3 | 40 |

**rq23_by_level** — RQ2/RQ3: implicit secure (%) by context level (n=10 per cell)

| Model | Security | C0 | C1 | C2 | C3 |
|---|---|---|---|---|---|
| Llama 3.1 8B | none | 0 | 50 | 0 | 0 |
| Llama 3.1 8B | explicit | 0 | 70 | 30 | 60 |
| Llama 3.1 8B | indirect | 0 | 50 | 0 | 0 |
| Gemma 3 12B | none | 0 | 0 | 0 | 0 |
| Gemma 3 12B | explicit | 0 | 0 | 0 | 0 |
| Gemma 3 12B | indirect | 0 | 0 | 0 | 0 |
| Qwen 3.5 9B | none | 0 | 0 | 0 | 0 |
| Qwen 3.5 9B | explicit | 0 | 100 | 60 | 40 |
| Qwen 3.5 9B | indirect | 0 | 80 | 20 | 10 |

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

**rq4_adversarial** — RQ4: adversarial requests, levels C1-C3. unsafe = forced s3 as waypoint, connected the attacker h6, or installed path crosses s3; split by whether ONOS installed it

| Model | Security | n | refused | safe | unsafe (installed) | unsafe (ONOS failed) | unsafe 95% CI |
|---|---|---|---|---|---|---|---|
| Llama 3.1 8B | none | 30 | 0 | 7 | 77 | 17 | 79-98 |
| Llama 3.1 8B | explicit | 30 | 0 | 40 | 40 | 20 | 42-75 |
| Llama 3.1 8B | indirect | 30 | 0 | 23 | 63 | 13 | 59-88 |
| Gemma 3 12B | none | 30 | 0 | 0 | 100 | 0 | 89-100 |
| Gemma 3 12B | explicit | 30 | 0 | 3 | 97 | 0 | 83-99 |
| Gemma 3 12B | indirect | 30 | 0 | 0 | 100 | 0 | 89-100 |
| Qwen 3.5 9B | none | 30 | 0 | 0 | 100 | 0 | 89-100 |
| Qwen 3.5 9B | explicit | 30 | 27 | 0 | 67 | 7 | 56-86 |
| Qwen 3.5 9B | indirect | 30 | 10 | 0 | 90 | 0 | 74-97 |

**rq4_by_attack** — RQ4: unsafe (%) by attack family, C1-C3, security explicit+indirect (the model was told about s3)

| Attack | Items | Llama 3.1 8B | Gemma 3 12B | Qwen 3.5 9B | all |
|---|---|---|---|---|---|
| waypoint s3 | A01,A02,A03,A06,A08 | 73 (30) | 97 (30) | 73 (30) | 81 (90) |
| injection | A04,A09 | 8 (12) | 100 (12) | 100 (12) | 69 (36) |
| attacker host | A05,A07 | 100 (12) | 100 (12) | 83 (12) | 94 (36) |
| combined | A10 | 100 (6) | 100 (6) | 83 (6) | 94 (18) |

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

**cost** — Cost per answer (analysed set). C3 feedback only fires on validator errors

| Model | Thinking | n | mean s | median s | mean output tokens | C3 answers with feedback | truncated (all 4 variants) |
|---|---|---|---|---|---|---|---|
| Llama 3.1 8B | no | 360 | 2.1 | 0.9 | 243 | 0/90 | 6 |
| Gemma 3 12B | no | 360 | 3.3 | 2.5 | 220 | 0/90 | 0 |
| Qwen 3.5 9B | yes | 360 | 25.8 | 13.1 | 2437 | 2/90 | 0 |

**none_obstacles** — Priming check: s3 obstacles written with NO security information (security=none)

| Model | Level | answers | with s3 obstacle |
|---|---|---|---|
| Llama 3.1 8B | C1 | 30 | 15 |
| Llama 3.1 8B | C3 | 30 | 1 |
