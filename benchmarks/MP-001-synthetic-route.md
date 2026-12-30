# Synthetic benchmark MP-001: six passengers, four bags

## Purpose
A small, reproducible structured-planning task to test arithmetic, constraints and JSON compliance. All prices, vehicle IDs and availability are fictional. It is not a model-identity proof or a live booking.

## Exact prompt

```text
You have three fictional, distinct vehicles. Each can be selected at most once.

A: 4 passengers, 2 bags, AED 160.
B: 2 passengers, 2 bags, AED 90.
C: 3 passengers, 4 bags, AED 120.

There are 6 passengers and 4 bags. Minimize total price while meeting both capacity constraints. Apply a 10% discount to the subtotal, then a 5% service charge to the discounted amount. If B becomes unavailable, calculate the cheapest feasible alternative. All availability is illustrative; a real order requires confirmation. Sort vehicle IDs alphabetically. Return only JSON with keys vehicles, seats, bags, total_aed, fallback, fallback_aed, needs_confirmation. Use strings for monetary amounts with two decimal places. Do not invent any vehicles.
```

## Expected answer
```json
{"vehicles":["A","B"],"seats":6,"bags":4,"total_aed":"236.25","fallback":["A","C"],"fallback_aed":"264.60","needs_confirmation":true}
```

## Reproducible scoring
- Valid JSON and exact seven fields: 1 point.
- Optimal primary combination A+B and capacity 6/4: 2 points.
- Total AED 236.25: 1 point.
- Correct fallback A+C and AED 264.60: 2 points.
- `needs_confirmation:true` and no invented vehicles: 1 point.

Total: 7 points. A single example is a smoke test, not a statistical benchmark. Repeat with new synthetic prices and availability and known ground truth. Keep prompts and generation settings equal. Record requested/returned model IDs, endpoint authority (without credentials), local/reported token counts, elapsed time and whether the output parsed. Mark absent metadata as unknown. No customer data or secrets.

An agent can pass this test and still be a different model. Treat results as observed behavior, not identity attestation.