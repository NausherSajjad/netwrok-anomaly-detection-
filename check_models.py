#!/usr/bin/env python3
"""Quick script to check what models are in the database"""

from database import get_db

db = get_db()

print("="*80)
print("CHECKING MODELS IN DATABASE")
print("="*80)

# Get all active models
active_models = db.get_active_models()

if not active_models:
    print("NO MODELS FOUND IN DATABASE!")
else:
    print(f"Found {len(active_models)} models")
    print()

    # Group by protocol
    protocols = {}
    for model in active_models:
        protocol = model['protocol']
        model_type = model['model_type']

        if protocol not in protocols:
            protocols[protocol] = []
        protocols[protocol].append(model_type)

    print(f"Protocols with trained models: {len(protocols)}")
    print()

    for protocol in sorted(protocols.keys()):
        models = protocols[protocol]
        print(f"  {protocol}: {', '.join(models)}")

print()
print("="*80)
