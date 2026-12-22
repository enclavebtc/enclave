# Writes bytecode.js from forge's build output (forge build first).
import json
bc = json.load(open('out/TimelockController.sol/TimelockController.json'))['bytecode']['object']
open('bytecode.js', 'w').write("// OpenZeppelin TimelockController 5.6.1 creation code, built from src/TimelockController.sol with\n// foundry.toml (solc 0.8.30, optimizer 200 runs, cancun). Rebuild: forge build && python3 make-bytecode.py\nexport const TIMELOCK_BYTECODE = '%s';\n" % bc)
