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
