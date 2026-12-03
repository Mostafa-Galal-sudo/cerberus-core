# CERBERUS E4 protocol benchmark

Generated from deterministic in-process HTTP/CoAP/DNS lab events.

| Protocol | Recall | FPR | F1 | Rule hits (attack) | Train | Test |
|---|---:|---:|---:|---:|---:|---:|
| http | 1.000 | 0.000 | 1.000 | 5.00 | 12 | 28 |
| coap | 1.000 | 0.000 | 1.000 | 5.00 | 12 | 28 |
| dns | 1.000 | 0.000 | 1.000 | 5.00 | 12 | 28 |

Attack events: `{"coap": 336, "dns": 336, "http": 336}`
Benign events: `{"coap": 144, "dns": 144, "http": 144}`
MQTT rows written: 0

## Gates

- http_recall: PASS
- http_fpr: PASS
- http_rules_active: PASS
- http_leak_free: PASS
- http_labelled: PASS
- coap_recall: PASS
- coap_fpr: PASS
- coap_rules_active: PASS
- coap_leak_free: PASS
- coap_labelled: PASS
- dns_recall: PASS
- dns_fpr: PASS
- dns_rules_active: PASS
- dns_leak_free: PASS
- dns_labelled: PASS
- mqtt_events_untouched: PASS
