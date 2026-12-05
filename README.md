# Proxy subscriptions

This repository fetches two Zhuhai public node sources, parses supported protocols, removes duplicates, and publishes a Clash-compatible YAML configuration.

## Sources
- Zhuhai share links: https://raw.githubusercontent.com/zhuhaiuk/free-nodes/main/nodes.txt
- Zhuhai Clash YAML: https://raw.githubusercontent.com/zhuhaiuk/free-nodes/main/clash_config.yaml

## Output
`dist/shadowrocket.yaml`

Raw URL: https://raw.githubusercontent.com/Mlies1134/proxy/main/dist/shadowrocket.yaml

GitHub Actions updates every six hours and supports manual runs. It merges and deduplicates the two sources; it does not guarantee every node is online or perform real latency tests. Use the client's URL-test feature to check availability. Public free nodes are untrusted; do not use them for sensitive accounts. Unsupported or malformed nodes are skipped, and a failed build does not overwrite the last published YAML.
