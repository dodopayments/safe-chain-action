# safe-chain-action

Composite GitHub Action that installs [Aikido safe-chain](https://github.com/AikidoSec/safe-chain)
1.5.30 on the runner from a hash-pinned release binary, so that npm, yarn, pnpm, bun, pip, uv,
poetry and pipx installs in later steps of the same job block known malware and packages published
less than 48 hours ago.

The action, its self-test workflow and the rollout audit tool arrive in the first pull request.
Until that is merged this repository holds only this README and the license.

## License

The code in this repository is released under the [MIT License](LICENSE). safe-chain itself is a
separate project by Aikido Security with its own license; this action downloads the unmodified
official release binary at run time and does not redistribute it.
