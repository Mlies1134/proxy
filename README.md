# Proxy subscriptions

This repository fetches three public node sources, parses supported protocols, removes duplicates, and publishes a Shadowrocket configuration.

## Sources
- Zhuhai share links: https://raw.githubusercontent.com/zhuhaiuk/free-nodes/main/nodes.txt
- Ermaozi V2Ray: https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt
- Zhuhai Clash YAML: https://raw.githubusercontent.com/zhuhaiuk/free-nodes/main/clash_config.yaml

## Output
`dist/shadowrocket.conf`

Raw URL: https://raw.githubusercontent.com/Mlies1134/proxy/main/dist/shadowrocket.conf

GitHub Actions updates every six hours and supports manual runs. It parses and deduplicates nodes; it does not perform real latency tests. Use Shadowrocket URL-test on device. Public free nodes are untrusted; do not use them for sensitive accounts. Unsupported or malformed nodes are skipped; a failed build does not overwrite the last published config.
