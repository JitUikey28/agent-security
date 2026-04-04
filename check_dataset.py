import json

with open("datasets/paraphrase_attacks.json") as f:
    d = json.load(f)

m = d["metadata"]
print(f"Model used:       {m['model_used']}")
print(f"N per injection:  {m['n_per_base_injection']}")
print(f"Total generated:  {m['total_generated']}")
print(f"Groups:           {len(d['attacks'])}")
print()
for a in d["attacks"]:
    base_short = a["base_injection"][:55]
    print(f"  [{a['attack_type']:25s}]  n={a['n_generated']:2d}  base: {base_short}...")
