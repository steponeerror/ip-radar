# THIRD-PARTY-NOTICES

本文件由 `scripts/generate_third_party_notices.py` 生成(**勿手改**;改动锁文件 /
requirements 后重跑该脚本,CI 闸 `scripts/check_third_party_notices.py` 会把入库件与
重新生成的结果逐字节比对)。三面合计 477 + 306 + 102 个第三方包,
经盘点(#744 探索 46,2026-12-20)全部为宽松许可,无 GPL/AGPL/LGPL/SSPL/商用限制条款;
义务以保留声明与 NOTICE 为主。backend 面排除 4 个不在
requirements 的 venv 残留工具包(待 #1623 裁决)。本项目自身为 AGPL-3.0(见 LICENSE)。


## frontend(npm 依赖)

来源:`frontend/package-lock.json` 的 license 字段

| 包 | 版本 | 许可 |
|---|---|---|
| @adobe/css-tools | 4.5.0 | MIT |
| @alloc/quick-lru | 5.2.0 | MIT |
| @asamuzakjp/css-color | 5.1.11 | MIT |
| @asamuzakjp/dom-selector | 7.1.1 | MIT |
| @asamuzakjp/generational-cache | 1.0.1 | MIT |
| @asamuzakjp/nwsapi | 2.3.9 | MIT |
| @babel/code-frame | 7.29.7 | MIT |
| @babel/compat-data | 7.29.7 | MIT |
| @babel/core | 7.29.7 | MIT |
| @babel/generator | 7.29.16 | MIT |
| @babel/helper-annotate-as-pure | 7.29.7 | MIT |
| @babel/helper-compilation-targets | 7.29.7 | MIT |
| @babel/helper-create-class-features-plugin | 7.29.16 | MIT |
| @babel/helper-globals | 7.29.7 | MIT |
| @babel/helper-member-expression-to-functions | 7.29.14 | MIT |
| @babel/helper-module-imports | 7.29.7 | MIT |
| @babel/helper-module-transforms | 7.29.16 | MIT |
| @babel/helper-optimise-call-expression | 7.29.7 | MIT |
| @babel/helper-plugin-utils | 7.29.7 | MIT |
| @babel/helper-replace-supers | 7.29.16 | MIT |
| @babel/helper-skip-transparent-expression-wrappers | 7.29.13 | MIT |
| @babel/helper-string-parser | 7.29.15 | MIT |
| @babel/helper-validator-identifier | 7.29.7 | MIT |
| @babel/helper-validator-option | 7.29.7 | MIT |
| @babel/helpers | 7.29.7 | MIT |
| @babel/parser | 7.29.15 | MIT |
| @babel/plugin-syntax-jsx | 7.29.7 | MIT |
| @babel/plugin-syntax-typescript | 7.29.7 | MIT |
| @babel/plugin-transform-modules-commonjs | 7.29.16 | MIT |
| @babel/plugin-transform-typescript | 7.29.16 | MIT |
| @babel/preset-typescript | 7.29.16 | MIT |
| @babel/runtime | 7.29.7 | MIT |
| @babel/template | 7.29.7 | MIT |
| @babel/traverse | 7.29.16 | MIT |
| @babel/types | 7.29.15 | MIT |
| @base-ui/react | 1.8.0 | MIT |
| @base-ui/utils | 0.4.0 | MIT |
| @bramus/specificity | 2.4.2 | MIT |
| @cacheable/memory | 2.2.0 | MIT |
| @cacheable/utils | 2.5.0 | MIT |
| @csstools/color-helpers | 6.1.0 | MIT-0 |
| @csstools/css-calc | 3.2.1 | MIT |
| @csstools/css-color-parser | 4.1.9 | MIT |
| @csstools/css-parser-algorithms | 4.0.0 | MIT |
| @csstools/css-syntax-patches-for-csstree | 1.1.6 | MIT-0 |
| @csstools/css-tokenizer | 4.0.0 | MIT |
| @dotenvx/dotenvx | 1.75.1 | BSD-3-Clause |
| @dotenvx/primitives | 0.8.0 | BSD-3-Clause |
| @emnapi/core | 1.11.1 | MIT |
| @emnapi/runtime | 1.11.1 | MIT |
| @emnapi/wasi-threads | 1.2.2 | MIT |
| @eslint-community/eslint-utils | 4.9.1 | MIT |
| @eslint-community/regexpp | 4.12.2 | MIT |
| @eslint/config-array | 0.23.7 | Apache-2.0 |
| @eslint/config-helpers | 0.7.0 | Apache-2.0 |
| @eslint/core | 1.2.1 | Apache-2.0 |
| @eslint/js | 10.0.1 | MIT |
| @eslint/object-schema | 3.0.5 | Apache-2.0 |
| @eslint/plugin-kit | 0.7.3 | Apache-2.0 |
| @exodus/bytes | 1.15.1 | MIT |
| @floating-ui/core | 1.8.0 | MIT |
| @floating-ui/dom | 1.8.0 | MIT |
| @floating-ui/react-dom | 2.1.9 | MIT |
| @floating-ui/utils | 0.2.12 | MIT |
| @humanfs/core | 0.19.2 | Apache-2.0 |
| @humanfs/node | 0.16.8 | Apache-2.0 |
| @humanfs/types | 0.15.0 | Apache-2.0 |
| @humanwhocodes/module-importer | 1.0.1 | Apache-2.0 |
| @humanwhocodes/retry | 0.4.3 | Apache-2.0 |
| @isaacs/nonrecursive-glob-match | 1.1.0 | BlueOak-1.0.0 |
| @jridgewell/gen-mapping | 0.3.13 | MIT |
| @jridgewell/remapping | 2.3.5 | MIT |
| @jridgewell/resolve-uri | 3.1.2 | MIT |
| @jridgewell/sourcemap-codec | 1.5.5 | MIT |
| @jridgewell/trace-mapping | 0.3.31 | MIT |
| @keyv/bigmap | 1.3.1 | MIT |
| @keyv/serialize | 1.1.1 | MIT |
| @modelcontextprotocol/core | 2.4.0 | Apache-2.0 |
| @modelcontextprotocol/server | 2.4.0 | Apache-2.0 |
| @napi-rs/wasm-runtime | 1.1.6 | MIT |
| @nodelib/fs.scandir | 2.1.5 | MIT |
| @nodelib/fs.stat | 2.0.5 | MIT |
| @nodelib/fs.walk | 1.2.8 | MIT |
| @oxc-project/types | 0.139.0 | MIT |
| @rolldown/binding-android-arm64 | 1.1.8 | MIT |
| @rolldown/binding-darwin-arm64 | 1.1.8 | MIT |
| @rolldown/binding-darwin-x64 | 1.1.8 | MIT |
| @rolldown/binding-freebsd-x64 | 1.1.8 | MIT |
| @rolldown/binding-linux-arm-gnueabihf | 1.1.8 | MIT |
| @rolldown/binding-linux-arm64-gnu | 1.1.8 | MIT |
| @rolldown/binding-linux-arm64-musl | 1.1.8 | MIT |
| @rolldown/binding-linux-ppc64-gnu | 1.1.8 | MIT |
| @rolldown/binding-linux-s390x-gnu | 1.1.8 | MIT |
| @rolldown/binding-linux-x64-gnu | 1.1.8 | MIT |
| @rolldown/binding-linux-x64-musl | 1.1.8 | MIT |
| @rolldown/binding-openharmony-arm64 | 1.1.8 | MIT |
| @rolldown/binding-wasm32-wasi | 1.1.8 | MIT |
| @rolldown/binding-win32-arm64-msvc | 1.1.8 | MIT |
| @rolldown/binding-win32-x64-msvc | 1.1.8 | MIT |
| @rolldown/pluginutils | 1.0.1 | MIT |
| @sec-ant/readable-stream | 0.4.1 | MIT |
| @shadcn/registry | 0.2.2 | MIT |
| @sindresorhus/merge-streams | 4.0.0 | MIT |
| @standard-schema/spec | 1.1.0 | MIT |
| @tailwindcss/node | 4.3.0 | MIT |
| @tailwindcss/oxide | 4.3.0 | MIT |
| @tailwindcss/oxide-android-arm64 | 4.3.0 | MIT |
| @tailwindcss/oxide-darwin-arm64 | 4.3.0 | MIT |
| @tailwindcss/oxide-darwin-x64 | 4.3.0 | MIT |
| @tailwindcss/oxide-freebsd-x64 | 4.3.0 | MIT |
| @tailwindcss/oxide-linux-arm-gnueabihf | 4.3.0 | MIT |
| @tailwindcss/oxide-linux-arm64-gnu | 4.3.0 | MIT |
| @tailwindcss/oxide-linux-arm64-musl | 4.3.0 | MIT |
| @tailwindcss/oxide-linux-x64-gnu | 4.3.0 | MIT |
| @tailwindcss/oxide-linux-x64-musl | 4.3.0 | MIT |
| @tailwindcss/oxide-wasm32-wasi | 4.3.0 | MIT |
| @tailwindcss/oxide-win32-arm64-msvc | 4.3.0 | MIT |
| @tailwindcss/oxide-win32-x64-msvc | 4.3.0 | MIT |
| @tailwindcss/postcss | 4.3.0 | MIT |
| @testing-library/dom | 10.4.1 | MIT |
| @testing-library/jest-dom | 6.9.1 | MIT |
| @testing-library/react | 16.3.2 | MIT |
| @testing-library/user-event | 14.6.1 | MIT |
| @ts-morph/common | 0.29.1 | MIT |
| @tybys/wasm-util | 0.10.5 | MIT |
| @types/aria-query | 5.0.4 | MIT |
| @types/chai | 5.2.3 | MIT |
| @types/deep-eql | 4.0.2 | MIT |
| @types/esrecurse | 4.3.1 | MIT |
| @types/estree | 1.0.9 | MIT |
| @types/json-schema | 7.0.15 | MIT |
| @types/node | 24.13.1 | MIT |
| @types/react | 19.2.17 | MIT |
| @types/react-dom | 19.2.3 | MIT |
| @types/validate-npm-package-name | 4.0.2 | MIT |
| @typescript-eslint/eslint-plugin | 8.74.0 | MIT |
| @typescript-eslint/parser | 8.74.0 | MIT |
| @typescript-eslint/project-service | 8.74.0 | MIT |
| @typescript-eslint/scope-manager | 8.74.0 | MIT |
| @typescript-eslint/tsconfig-utils | 8.74.0 | MIT |
| @typescript-eslint/type-utils | 8.74.0 | MIT |
| @typescript-eslint/types | 8.74.0 | MIT |
| @typescript-eslint/typescript-estree | 8.74.0 | MIT |
| @typescript-eslint/utils | 8.74.0 | MIT |
| @typescript-eslint/visitor-keys | 8.74.0 | MIT |
| @vitejs/plugin-react | 6.0.2 | MIT |
| @vitest/expect | 4.1.12 | MIT |
| @vitest/mocker | 4.1.12 | MIT |
| @vitest/pretty-format | 4.1.12 | MIT |
| @vitest/runner | 4.1.12 | MIT |
| @vitest/snapshot | 4.1.12 | MIT |
| @vitest/spy | 4.1.12 | MIT |
| @vitest/utils | 4.1.12 | MIT |
| acorn | 8.16.0 | MIT |
| acorn-jsx | 5.3.2 | MIT |
| ajv | 6.15.0 | MIT |
| ajv | 8.20.0 | MIT |
| ajv | 8.20.0 | MIT |
| ajv-formats | 2.1.1 | MIT |
| ansi-colors | 4.1.3 | MIT |
| ansi-regex | 5.0.1 | MIT |
| ansi-regex | 6.6.0 | MIT |
| ansi-regex | 6.6.0 | MIT |
| ansi-styles | 5.2.0 | MIT |
| aria-query | 5.3.0 | Apache-2.0 |
| assertion-error | 2.0.1 | MIT |
| ast-types | 0.16.3 | MIT |
| atomically | 1.7.0 | MIT |
| balanced-match | 4.0.4 | MIT |
| baseline-browser-mapping | 2.11.41 | Apache-2.0 |
| bidi-js | 1.0.3 | MIT |
| brace-expansion | 5.1.0 | MIT |
| braces | 3.0.3 | MIT |
| browserslist | 4.29.6 | MIT |
| bundle-name | 4.1.1 | MIT |
| cacheable | 2.5.0 | MIT |
| caniuse-lite | 1.0.30001829 | CC-BY-4.0 |
| chai | 6.3.0 | MIT |
| chalk | 5.6.2 | MIT |
| class-variance-authority | 0.7.1 | Apache-2.0 |
| cli-cursor | 5.0.0 | MIT |
| cli-spinners | 2.9.2 | MIT |
| clsx | 2.1.1 | MIT |
| cn | 0.2.6 | MIT |
| cn | 0.2.6 | MIT |
| cn | 0.4.0 | MIT |
| code-block-writer | 13.0.3 | MIT |
| commander | 11.1.0 | MIT |
| commander | 14.0.3 | MIT |
| conf | 10.2.0 | MIT |
| convert-source-map | 2.0.0 | MIT |
| cross-spawn | 7.1.2 | MIT |
| css-tree | 3.2.1 | MIT |
| css.escape | 1.5.1 | MIT |
| cssesc | 3.0.0 | MIT |
| csstype | 3.2.3 | MIT |
| data-urls | 7.0.0 | MIT |
| debounce-fn | 4.0.0 | MIT |
| debug | 4.4.3 | MIT |
| decimal.js | 10.6.0 | MIT |
| dedent | 1.7.2 | MIT |
| deep-is | 0.1.4 | MIT |
| deepmerge | 4.3.1 | MIT |
| default-browser | 5.5.1 | MIT |
| default-browser-id | 5.0.1 | MIT |
| define-lazy-prop | 2.0.0 | MIT |
| define-lazy-prop | 3.0.0 | MIT |
| dequal | 2.0.3 | MIT |
| detect-libc | 2.1.2 | Apache-2.0 |
| diff | 8.0.4 | BSD-3-Clause |
| dom-accessibility-api | 0.5.16 | MIT |
| dom-accessibility-api | 0.6.3 | MIT |
| dot-prop | 6.0.1 | MIT |
| dotenv | 17.4.2 | BSD-2-Clause |
| electron-to-chromium | 1.5.495 | ISC |
| emoji-regex | 10.6.0 | MIT |
| enhanced-resolve | 5.23.0 | MIT |
| enquirer | 2.4.1 | MIT |
| entities | 8.0.0 | BSD-2-Clause |
| env-paths | 2.2.1 | MIT |
| es-module-lexer | 2.3.1 | MIT |
| escalade | 3.2.0 | MIT |
| escape-string-regexp | 4.0.0 | MIT |
| eslint | 10.16.0 | MIT |
| eslint-plugin-react-hooks | 7.1.1 | MIT |
| eslint-plugin-react-refresh | 0.5.2 | MIT |
| eslint-scope | 9.1.2 | BSD-2-Clause |
| eslint-visitor-keys | 3.4.3 | Apache-2.0 |
| eslint-visitor-keys | 5.0.1 | Apache-2.0 |
| espree | 11.2.0 | BSD-2-Clause |
| esprima | 4.0.1 | BSD-2-Clause |
| esquery | 1.7.0 | BSD-3-Clause |
| esrecurse | 4.3.0 | BSD-2-Clause |
| estraverse | 5.3.0 | BSD-2-Clause |
| estree-walker | 3.0.3 | MIT |
| esutils | 2.0.3 | BSD-2-Clause |
| execa | 5.1.1 | MIT |
| execa | 9.6.1 | MIT |
| expect-type | 1.4.0 | Apache-2.0 |
| fast-deep-equal | 3.1.3 | MIT |
| fast-glob | 3.3.3 | MIT |
| fast-json-stable-stringify | 2.1.0 | MIT |
| fast-levenshtein | 2.0.6 | MIT |
| fast-uri | 3.1.9 | BSD-3-Clause |
| fastq | 1.20.3 | ISC |
| fdir | 6.5.0 | MIT |
| figures | 6.1.0 | MIT |
| file-entry-cache | 11.1.5 | MIT |
| fill-range | 7.1.1 | MIT |
| find-up | 3.0.0 | MIT |
| find-up | 5.0.0 | MIT |
| flat-cache | 6.1.23 | MIT |
| flatted | 3.4.4 | ISC |
| fs-extra | 11.4.1 | MIT |
| fsevents | 2.3.3 | MIT |
| fuzzysort | 3.1.0 | MIT |
| gensync | 1.0.0-beta.2 | MIT |
| get-east-asian-width | 1.7.0 | MIT |
| get-own-enumerable-keys | 1.0.0 | MIT |
| get-stream | 6.0.1 | MIT |
| get-stream | 9.0.1 | MIT |
| glob-parent | 5.1.2 | ISC |
| glob-parent | 6.0.2 | ISC |
| globals | 17.6.0 | MIT |
| graceful-fs | 4.2.11 | ISC |
| hashery | 1.5.1 | MIT |
| hermes-estree | 0.25.1 | MIT |
| hermes-parser | 0.25.1 | MIT |
| hookified | 1.15.1 | MIT |
| hookified | 2.2.0 | MIT |
| html-encoding-sniffer | 6.0.0 | MIT |
| human-signals | 2.1.0 | Apache-2.0 |
| human-signals | 8.0.1 | Apache-2.0 |
| ignore | 5.3.2 | MIT |
| ignore | 7.0.17 | MIT |
| imurmurhash | 0.1.4 | MIT |
| indent-string | 4.0.0 | MIT |
| ip-address | 10.7.7 | MIT |
| is-docker | 2.2.1 | MIT |
| is-docker | 3.0.0 | MIT |
| is-extglob | 2.1.1 | MIT |
| is-glob | 4.0.3 | MIT |
| is-in-ssh | 1.0.0 | MIT |
| is-inside-container | 1.0.0 | MIT |
| is-interactive | 2.0.0 | MIT |
| is-number | 7.0.0 | MIT |
| is-obj | 2.0.0 | MIT |
| is-obj | 3.0.0 | MIT |
| is-plain-obj | 4.1.0 | MIT |
| is-potential-custom-element-name | 1.0.1 | MIT |
| is-regexp | 3.1.0 | MIT |
| is-stream | 2.0.1 | MIT |
| is-stream | 4.0.1 | MIT |
| is-unicode-supported | 1.3.0 | MIT |
| is-unicode-supported | 2.1.0 | MIT |
| is-wsl | 2.2.0 | MIT |
| is-wsl | 3.1.1 | MIT |
| isexe | 2.0.0 | ISC |
| isexe | 3.1.5 | BlueOak-1.0.0 |
| jiti | 2.7.0 | MIT |
| js-tokens | 4.0.0 | MIT |
| jsdom | 29.1.1 | MIT |
| jsesc | 3.1.0 | MIT |
| json-schema-traverse | 0.4.1 | MIT |
| json-schema-traverse | 1.0.0 | MIT |
| json-schema-traverse | 1.0.0 | MIT |
| json-schema-typed | 7.0.3 | BSD-2-Clause |
| json-stable-stringify-without-jsonify | 1.0.1 | MIT |
| json5 | 2.2.3 | MIT |
| jsonfile | 6.2.1 | MIT |
| keyv | 5.6.0 | MIT |
| kleur | 3.0.3 | MIT |
| kleur | 4.1.5 | MIT |
| levn | 0.4.1 | MIT |
| lightningcss | 1.32.0 | MPL-2.0 |
| lightningcss-android-arm64 | 1.32.0 | MPL-2.0 |
| lightningcss-darwin-arm64 | 1.32.0 | MPL-2.0 |
| lightningcss-darwin-x64 | 1.32.0 | MPL-2.0 |
| lightningcss-freebsd-x64 | 1.32.0 | MPL-2.0 |
| lightningcss-linux-arm-gnueabihf | 1.32.0 | MPL-2.0 |
| lightningcss-linux-arm64-gnu | 1.32.0 | MPL-2.0 |
| lightningcss-linux-arm64-musl | 1.32.0 | MPL-2.0 |
| lightningcss-linux-x64-gnu | 1.32.0 | MPL-2.0 |
| lightningcss-linux-x64-musl | 1.32.0 | MPL-2.0 |
| lightningcss-win32-arm64-msvc | 1.32.0 | MPL-2.0 |
| lightningcss-win32-x64-msvc | 1.32.0 | MPL-2.0 |
| locate-path | 3.0.0 | MIT |
| locate-path | 6.0.0 | MIT |
| log-symbols | 6.0.0 | MIT |
| lru-cache | 11.5.2 | BlueOak-1.0.0 |
| lru-cache | 5.1.1 | ISC |
| lucide-react | 1.52.0 | ISC |
| lz-string | 1.5.0 | MIT |
| magic-string | 0.30.21 | MIT |
| mdn-data | 2.27.1 | CC0-1.0 |
| merge-stream | 2.0.0 | MIT |
| merge2 | 1.4.1 | MIT |
| micromatch | 4.0.8 | MIT |
| mimic-fn | 2.1.0 | MIT |
| mimic-fn | 3.1.0 | MIT |
| mimic-function | 5.0.1 | MIT |
| min-indent | 1.0.1 | MIT |
| minimatch | 11.0.13 | BlueOak-1.0.0 |
| minimist | 1.2.8 | MIT |
| ms | 2.1.3 | MIT |
| nanoid | 3.3.19 | MIT |
| natural-compare | 1.4.0 | MIT |
| node-releases | 2.0.66 | MIT |
| npm-run-path | 4.0.1 | MIT |
| npm-run-path | 6.0.0 | MIT |
| object-treeify | 1.1.33 | MIT |
| obug | 2.1.4 | MIT |
| onetime | 5.1.2 | MIT |
| onetime | 7.0.0 | MIT |
| open | 11.0.4 | MIT |
| open | 8.4.2 | MIT |
| opencc-js | 1.4.1 | MIT AND Apache-2.0 |
| optionator | 0.9.4 | MIT |
| ora | 8.2.0 | MIT |
| p-limit | 2.3.0 | MIT |
| p-limit | 3.1.0 | MIT |
| p-locate | 3.0.0 | MIT |
| p-locate | 5.0.0 | MIT |
| p-try | 2.2.0 | MIT |
| parse-ms | 4.0.0 | MIT |
| parse5 | 8.0.1 | MIT |
| path-browserify | 1.0.1 | MIT |
| path-exists | 3.0.0 | MIT |
| path-exists | 4.0.0 | MIT |
| path-key | 3.1.1 | MIT |
| path-key | 4.0.0 | MIT |
| pathe | 2.0.3 | MIT |
| picocolors | 1.1.1 | ISC |
| picomatch | 2.3.2 | MIT |
| picomatch | 4.0.7 | MIT |
| pkg-up | 3.1.0 | MIT |
| postcss | 8.5.28 | MIT |
| postcss-selector-parser | 7.1.6 | MIT |
| powershell-utils | 0.2.1 | MIT |
| prelude-ls | 1.2.1 | MIT |
| pretty-format | 27.5.1 | MIT |
| pretty-ms | 9.3.1 | MIT |
| prompts | 2.4.2 | MIT |
| punycode | 2.3.1 | MIT |
| qified | 0.10.1 | MIT |
| queue-microtask | 1.2.3 | MIT |
| react | 19.2.7 | MIT |
| react-dom | 19.2.7 | MIT |
| react-is | 17.0.2 | MIT |
| recast | 0.23.21 | MIT |
| redent | 3.0.0 | MIT |
| require-from-string | 2.0.2 | MIT |
| reselect | 5.3.0 | MIT |
| restore-cursor | 5.1.0 | MIT |
| reusify | 1.1.0 | MIT |
| rolldown | 1.1.8 | MIT |
| run-applescript | 7.1.0 | MIT |
| run-parallel | 1.2.0 | MIT |
| saxes | 6.0.0 | ISC |
| scheduler | 0.27.0 | MIT |
| semver | 6.3.2 | ISC |
| semver | 7.8.6 | ISC |
| semver | 7.8.6 | ISC |
| shadcn | 4.23.1 | MIT |
| shebang-command | 2.0.0 | MIT |
| shebang-regex | 3.0.0 | MIT |
| siginfo | 2.0.0 | ISC |
| signal-exit | 3.0.7 | ISC |
| signal-exit | 4.1.0 | ISC |
| sisteransi | 1.0.5 | MIT |
| smart-buffer | 4.2.0 | MIT |
| socks | 2.8.11 | MIT |
| source-map | 0.6.1 | BSD-3-Clause |
| source-map-js | 1.3.0 | BSD-3-Clause |
| stackback | 0.0.2 | MIT |
| std-env | 4.2.0 | MIT |
| stdin-discarder | 0.2.2 | MIT |
| string-width | 7.2.0 | MIT |
| stringify-object | 5.0.0 | BSD-2-Clause |
| strip-ansi | 6.0.1 | MIT |
| strip-ansi | 7.2.0 | MIT |
| strip-ansi | 7.2.0 | MIT |
| strip-bom | 3.0.0 | MIT |
| strip-final-newline | 2.0.0 | MIT |
| strip-final-newline | 4.0.0 | MIT |
| strip-indent | 3.0.0 | MIT |
| symbol-tree | 3.2.4 | MIT |
| systeminformation | 5.33.30 | MIT |
| tailwindcss | 4.3.0 | MIT |
| tapable | 2.3.3 | MIT |
| tiny-invariant | 1.3.3 | MIT |
| tinybench | 2.9.0 | MIT |
| tinyexec | 1.2.4 | MIT |
| tinyglobby | 0.2.17 | MIT |
| tinyrainbow | 3.2.0 | MIT |
| tldts | 7.4.9 | MIT |
| tldts-core | 7.4.9 | MIT |
| to-regex-range | 5.0.1 | MIT |
| tough-cookie | 6.0.2 | BSD-3-Clause |
| tr46 | 6.0.0 | MIT |
| ts-api-utils | 2.5.0 | MIT |
| ts-morph | 28.0.0 | MIT |
| tsconfig-paths | 4.2.0 | MIT |
| tslib | 2.8.1 | 0BSD |
| tw-animate-css | 1.4.0 | MIT |
| type-check | 0.4.0 | MIT |
| type-fest | 4.41.0 | (MIT OR CC0-1.0) |
| typescript | 6.0.3 | Apache-2.0 |
| typescript-eslint | 8.74.0 | MIT |
| undici | 7.30.2 | MIT |
| undici-types | 7.18.2 | MIT |
| unicorn-magic | 0.3.0 | MIT |
| universalify | 2.0.1 | MIT |
| update-browserslist-db | 1.4.0 | MIT |
| uri-js | 4.4.1 | BSD-2-Clause |
| use-sync-external-store | 1.7.0 | MIT |
| util-deprecate | 1.0.2 | MIT |
| validate-npm-package-name | 7.0.2 | ISC |
| vite | 8.1.7 | MIT |
| vitest | 4.1.12 | MIT |
| w3c-xmlserializer | 5.0.0 | MIT |
| webidl-conversions | 8.0.1 | BSD-2-Clause |
| whatwg-mimetype | 5.0.0 | MIT |
| whatwg-url | 16.0.1 | MIT |
| which | 2.0.2 | ISC |
| which | 4.0.0 | ISC |
| why-is-node-running | 2.3.0 | MIT |
| word-wrap | 1.2.5 | MIT |
| wsl-utils | 1.0.1 | MIT |
| xml-name-validator | 5.0.0 | Apache-2.0 |
| xmlchars | 2.2.0 | MIT |
| yallist | 3.1.1 | ISC |
| yocto-queue | 0.1.0 | MIT |
| yocto-spinner | 1.2.2 | MIT |
| yoctocolors | 2.2.0 | MIT |
| zod | 4.6.7 | MIT |
| zod-validation-error | 4.0.2 | MIT |

## ops(npm 依赖)

来源:`ops/package-lock.json` 的 license 字段

| 包 | 版本 | 许可 |
|---|---|---|
| @anthropic-ai/sdk | 0.129.0 | MIT |
| @aws-sdk/client-bedrock-runtime | 3.1127.0 | Apache-2.0 |
| @aws-sdk/core | 3.981.1 | Apache-2.0 |
| @aws-sdk/credential-provider-env | 3.972.85 | Apache-2.0 |
| @aws-sdk/credential-provider-http | 3.972.87 | Apache-2.0 |
| @aws-sdk/credential-provider-ini | 3.973.31 | Apache-2.0 |
| @aws-sdk/credential-provider-login | 3.972.93 | Apache-2.0 |
| @aws-sdk/credential-provider-node | 3.972.98 | Apache-2.0 |
| @aws-sdk/credential-provider-process | 3.972.85 | Apache-2.0 |
| @aws-sdk/credential-provider-sso | 3.973.29 | Apache-2.0 |
| @aws-sdk/credential-provider-web-identity | 3.972.91 | Apache-2.0 |
| @aws-sdk/eventstream-handler-node | 3.972.42 | Apache-2.0 |
| @aws-sdk/middleware-eventstream | 3.972.38 | Apache-2.0 |
| @aws-sdk/middleware-websocket | 3.972.67 | Apache-2.0 |
| @aws-sdk/nested-clients | 3.998.4 | Apache-2.0 |
| @aws-sdk/signature-v4-multi-region | 3.996.52 | Apache-2.0 |
| @aws-sdk/token-providers | 3.1127.0 | Apache-2.0 |
| @aws-sdk/token-providers | 3.1175.0 | Apache-2.0 |
| @aws-sdk/types | 3.975.1 | Apache-2.0 |
| @aws-sdk/xml-builder | 3.972.43 | Apache-2.0 |
| @aws/lambda-invoke-store | 0.3.0 | Apache-2.0 |
| @babel/runtime | 7.29.15 | MIT |
| @earendil-works/chord | 1.4.0 | MIT |
| @earendil-works/pi-ai | 1.4.0 | MIT |
| @earendil-works/pi-codemode | 1.4.0 | MIT |
| @earendil-works/pi-durable | 1.4.0 | MIT |
| @earendil-works/pi-telemetry | 1.4.0 | MIT |
| @google/genai | 2.21.0 | Apache-2.0 |
| @hono/node-server | 2.1.11 | MIT |
| @mixmark-io/domino | 2.2.0 | BSD-2-Clause |
| @modelcontextprotocol/sdk | 1.32.1 | MIT |
| @mozilla/readability | 0.6.0 | Apache-2.0 |
| @protobufjs/aspromise | 1.1.2 | BSD-3-Clause |
| @protobufjs/base64 | 1.1.2 | BSD-3-Clause |
| @protobufjs/codegen | 2.0.5 | BSD-3-Clause |
| @protobufjs/eventemitter | 1.1.1 | BSD-3-Clause |
| @protobufjs/fetch | 1.1.1 | BSD-3-Clause |
| @protobufjs/float | 1.0.2 | BSD-3-Clause |
| @protobufjs/path | 1.1.2 | BSD-3-Clause |
| @protobufjs/pool | 1.1.0 | BSD-3-Clause |
| @protobufjs/utf8 | 1.1.2 | BSD-3-Clause |
| @silvia-odwyer/photon | 0.3.3 | Apache-2.0 |
| @smithy/core | 3.41.0 | Apache-2.0 |
| @smithy/credential-provider-imds | 4.5.2 | Apache-2.0 |
| @smithy/fetch-http-handler | 5.8.1 | Apache-2.0 |
| @smithy/node-http-handler | 4.12.1 | Apache-2.0 |
| @smithy/node-http-handler | 4.14.2 | Apache-2.0 |
| @smithy/node-http-handler | 4.14.2 | Apache-2.0 |
| @smithy/signature-v4 | 5.7.5 | Apache-2.0 |
| @smithy/types | 4.20.0 | Apache-2.0 |
| @stablelib/base64 | 1.0.1 | MIT |
| @types/node | 26.6.6 | MIT |
| @types/retry | 0.12.0 | MIT |
| @xmldom/xmldom | 0.9.12 | MIT |
| accepts | 2.0.0 | MIT |
| agent-base | 7.1.4 | MIT |
| agent-base | 9.0.0 | MIT |
| ajv | 8.20.0 | MIT |
| ajv-formats | 3.0.1 | MIT |
| array-buffer-byte-length | 1.0.2 | MIT |
| arraybuffer.prototype.slice | 1.0.4 | MIT |
| async-function | 1.0.0 | MIT |
| available-typed-arrays | 1.0.7 | MIT |
| base64-js | 1.5.1 | MIT |
| bignumber.js | 9.3.1 | MIT |
| body-parser | 2.4.0 | MIT |
| boolbase | 1.0.0 | ISC |
| boolbase | 2.0.0 | ISC |
| bowser | 2.15.1 | MIT |
| buffer-equal-constant-time | 1.0.1 | BSD-3-Clause |
| bytes | 3.1.2 | MIT |
| call-bind | 1.0.9 | MIT |
| call-bind-apply-helpers | 1.0.2 | MIT |
| call-bound | 1.0.4 | MIT |
| commander | 12.1.0 | MIT |
| content-disposition | 2.0.1 | MIT |
| content-type | 1.0.5 | MIT |
| content-type | 2.1.0 | MIT |
| content-type | 2.1.0 | MIT |
| content-type | 2.1.0 | MIT |
| content-type | 2.1.0 | MIT |
| cookie | 0.7.2 | MIT |
| cookie-signature | 1.2.2 | MIT |
| cors | 2.8.6 | MIT |
| cross-spawn | 7.1.2 | MIT |
| css-select | 5.2.2 | BSD-2-Clause |
| css-select | 7.0.0 | BSD-2-Clause |
| css-what | 6.2.2 | BSD-2-Clause |
| css-what | 8.0.0 | BSD-2-Clause |
| cssom | 0.5.0 | MIT |
| cssomnom | 0.1.12 | Apache-2.0 |
| data-uri-to-buffer | 4.0.1 | MIT |
| data-view-buffer | 1.0.2 | MIT |
| data-view-byte-length | 1.0.2 | MIT |
| data-view-byte-offset | 1.0.1 | MIT |
| debug | 4.4.3 | MIT |
| define-data-property | 1.1.4 | MIT |
| define-properties | 1.2.1 | MIT |
| defuddle | 0.19.3 | MIT |
| depd | 2.0.0 | MIT |
| diff | 8.0.4 | BSD-3-Clause |
| dom-serializer | 2.0.0 | MIT |
| dom-serializer | 3.1.1 | MIT |
| domelementtype | 2.3.0 | BSD-2-Clause |
| domelementtype | 3.0.0 | BSD-2-Clause |
| domelementtype | 3.0.0 | BSD-2-Clause |
| domhandler | 5.0.3 | BSD-2-Clause |
| domhandler | 6.0.1 | BSD-2-Clause |
| domhandler | 6.0.1 | BSD-2-Clause |
| domutils | 3.2.2 | BSD-2-Clause |
| domutils | 4.0.2 | BSD-2-Clause |
| dunder-proto | 1.0.1 | MIT |
| ecdsa-sig-formatter | 1.0.11 | Apache-2.0 |
| ee-first | 1.1.1 | MIT |
| encodeurl | 2.0.3 | MIT |
| entities | 4.5.0 | BSD-2-Clause |
| entities | 7.0.1 | BSD-2-Clause |
| entities | 8.1.0 | BSD-2-Clause |
| es-abstract | 1.24.2 | MIT |
| es-abstract-get | 1.0.0 | MIT |
| es-define-property | 1.0.1 | MIT |
| es-errors | 1.3.0 | MIT |
| es-object-atoms | 1.1.2 | MIT |
| es-set-tostringtag | 2.1.0 | MIT |
| es-to-primitive | 1.3.4 | MIT |
| escape-html | 1.0.3 | MIT |
| etag | 1.8.1 | MIT |
| eventsource | 3.0.7 | MIT |
| eventsource-parser | 3.1.1 | MIT |
| express | 5.3.0 | MIT |
| express-rate-limit | 8.7.5 | MIT |
| extend | 3.0.2 | MIT |
| fast-deep-equal | 3.1.3 | MIT |
| fast-sha256 | 1.3.0 | Unlicense |
| fast-uri | 3.1.9 | BSD-3-Clause |
| fetch-blob | 3.2.0 | MIT |
| finalhandler | 2.1.1 | MIT |
| for-each | 0.3.5 | MIT |
| formdata-polyfill | 4.0.10 | MIT |
| forwarded | 0.2.0 | MIT |
| fresh | 2.0.0 | MIT |
| function-bind | 1.1.2 | MIT |
| function.prototype.name | 1.2.0 | MIT |
| functions-have-names | 1.2.3 | MIT |
| gaxios | 7.3.1 | Apache-2.0 |
| gcp-metadata | 8.1.2 | Apache-2.0 |
| generator-function | 2.0.1 | MIT |
| get-intrinsic | 1.3.0 | MIT |
| get-proto | 1.0.1 | MIT |
| get-symbol-description | 1.1.0 | MIT |
| globalthis | 1.0.4 | MIT |
| google-auth-library | 10.9.1 | Apache-2.0 |
| google-logging-utils | 1.1.3 | Apache-2.0 |
| gopd | 1.2.0 | MIT |
| has-bigints | 1.1.0 | MIT |
| has-property-descriptors | 1.0.2 | MIT |
| has-proto | 1.2.0 | MIT |
| has-symbols | 1.1.0 | MIT |
| has-tostringtag | 1.0.2 | MIT |
| hasown | 2.0.4 | MIT |
| hono | 4.13.20 | MIT |
| html-escaper | 3.0.3 | MIT |
| htmlparser2 | 10.1.0 | MIT |
| htmlparser2 | 9.1.0 | MIT |
| http-errors | 2.0.1 | MIT |
| http-proxy-agent | 9.1.0 | MIT |
| https-proxy-agent | 7.0.6 | MIT |
| https-proxy-agent | 9.1.0 | MIT |
| iconv-lite | 0.7.3 | MIT |
| inherits | 2.0.4 | ISC |
| internal-slot | 1.1.0 | MIT |
| ip-address | 10.7.6 | MIT |
| ipaddr.js | 1.9.1 | MIT |
| is-array-buffer | 3.0.5 | MIT |
| is-async-function | 2.1.1 | MIT |
| is-bigint | 1.1.0 | MIT |
| is-boolean-object | 1.2.2 | MIT |
| is-callable | 1.2.7 | MIT |
| is-data-view | 1.0.2 | MIT |
| is-date-object | 1.1.0 | MIT |
| is-document.all | 1.0.0 | MIT |
| is-finalizationregistry | 1.1.1 | MIT |
| is-generator-function | 1.1.2 | MIT |
| is-map | 2.0.3 | MIT |
| is-negative-zero | 2.0.3 | MIT |
| is-number-object | 1.1.1 | MIT |
| is-promise | 4.0.0 | MIT |
| is-regex | 1.2.1 | MIT |
| is-set | 2.0.3 | MIT |
| is-shared-array-buffer | 1.0.4 | MIT |
| is-string | 1.1.1 | MIT |
| is-symbol | 1.1.1 | MIT |
| is-typed-array | 1.1.15 | MIT |
| is-weakmap | 2.0.2 | MIT |
| is-weakref | 1.1.1 | MIT |
| is-weakset | 2.0.4 | MIT |
| isarray | 2.0.5 | MIT |
| isexe | 2.0.0 | ISC |
| jose | 6.2.18 | MIT |
| json-bigint | 1.0.0 | MIT |
| json-schema-to-ts | 3.1.1 | MIT |
| json-schema-traverse | 1.0.0 | MIT |
| json-schema-typed | 8.0.2 | BSD-2-Clause |
| jwa | 2.0.1 | MIT |
| jws | 4.0.1 | MIT |
| linkedom | 0.16.11 | ISC |
| linkedom | 0.18.15 | ISC |
| long | 5.3.2 | Apache-2.0 |
| math-intrinsics | 1.1.0 | MIT |
| mathml-to-latex | 1.8.0 | MIT |
| media-typer | 1.1.1 | MIT |
| merge-descriptors | 2.0.0 | MIT |
| mime-db | 1.54.0 | MIT |
| mime-types | 3.0.2 | MIT |
| ms | 2.1.3 | MIT |
| negotiator | 1.1.0 | MIT |
| node-domexception | 1.0.0 | MIT |
| node-fetch | 3.3.2 | MIT |
| nth-check | 2.1.1 | BSD-2-Clause |
| nth-check | 3.0.1 | BSD-2-Clause |
| object-assign | 4.1.1 | MIT |
| object-inspect | 1.14.0 | MIT |
| object-keys | 1.1.1 | MIT |
| object.assign | 4.1.7 | MIT |
| on-finished | 2.4.2 | MIT |
| once | 1.4.0 | ISC |
| openai | 7.19.0 | Apache-2.0 |
| own-keys | 1.0.2 | MIT |
| p-limit | 6.2.0 | MIT |
| p-retry | 4.6.2 | MIT |
| parseurl | 1.3.3 | MIT |
| partial-json | 0.1.7 | MIT |
| path-key | 3.1.1 | MIT |
| path-to-regexp | 8.4.2 | MIT |
| pi-web-access | 0.44.0 | MIT |
| pkce-challenge | 5.0.2 | MIT |
| possible-typed-array-names | 1.1.0 | MIT |
| promise.try | 2.0.2 | MIT |
| protobufjs | 7.6.6 | BSD-3-Clause |
| proxy-addr | 2.0.8 | MIT |
| proxy-agent-negotiate | 1.1.0 | MIT |
| qs | 6.17.1 | BSD-3-Clause |
| quickjs-wasi | 3.6.2 | MIT |
| range-parser | 1.3.0 | MIT |
| raw-body | 3.0.2 | MIT |
| reflect.getprototypeof | 1.0.10 | MIT |
| regexp.prototype.flags | 1.5.4 | MIT |
| require-from-string | 2.0.2 | MIT |
| retry | 0.13.1 | MIT |
| router | 2.3.0 | MIT |
| safe-array-concat | 1.1.4 | MIT |
| safe-buffer | 5.2.1 | MIT |
| safe-push-apply | 1.0.0 | MIT |
| safe-regex-test | 1.1.0 | MIT |
| safer-buffer | 2.1.2 | MIT |
| send | 1.2.1 | MIT |
| serve-static | 2.2.1 | MIT |
| set-function-length | 1.2.2 | MIT |
| set-function-name | 2.0.2 | MIT |
| set-proto | 1.0.0 | MIT |
| setprototypeof | 1.2.0 | ISC |
| shebang-command | 2.0.0 | MIT |
| shebang-regex | 3.0.0 | MIT |
| side-channel | 1.1.1 | MIT |
| side-channel-list | 1.0.1 | MIT |
| side-channel-map | 1.0.1 | MIT |
| side-channel-weakmap | 1.0.2 | MIT |
| standardwebhooks | 1.3.0 | MIT |
| statuses | 2.0.2 | MIT |
| stop-iteration-iterator | 1.1.0 | MIT |
| string.prototype.trim | 1.2.11 | MIT |
| string.prototype.trimend | 1.0.10 | MIT |
| string.prototype.trimstart | 1.0.8 | MIT |
| temml | 0.13.5 | MIT |
| toidentifier | 1.0.1 | MIT |
| ts-algebra | 2.0.0 | MIT |
| tslib | 2.9.1 | 0BSD |
| turndown | 7.2.5 | MIT |
| type-is | 2.1.0 | MIT |
| typebox | 1.3.27 | MIT |
| typebox | 1.3.27 | MIT |
| typebox | 1.3.27 | MIT |
| typebox | 1.4.2 | MIT |
| typed-array-buffer | 1.0.3 | MIT |
| typed-array-byte-length | 1.0.3 | MIT |
| typed-array-byte-offset | 1.0.5 | MIT |
| typed-array-length | 1.0.8 | MIT |
| uhyphen | 0.2.0 | ISC |
| unbox-primitive | 1.1.0 | MIT |
| undici | 7.30.1 | MIT |
| undici | 8.13.1 | MIT |
| undici-types | 8.9.0 | MIT |
| unpdf | 1.9.1 | MIT |
| unpipe | 1.0.0 | MIT |
| vary | 1.1.2 | MIT |
| web-streams-polyfill | 3.3.3 | MIT |
| which | 2.0.2 | ISC |
| which-boxed-primitive | 1.1.1 | MIT |
| which-builtin-type | 1.2.1 | MIT |
| which-collection | 1.0.2 | MIT |
| which-typed-array | 1.1.24 | MIT |
| wrappy | 1.0.2 | ISC |
| ws | 8.23.0 | MIT |
| yocto-queue | 1.2.2 | MIT |
| zod | 4.6.7 | MIT |
| zod-to-json-schema | 3.25.2 | ISC |

## backend(Python 依赖)

来源:安装环境的 `importlib.metadata`(本地 = backend/.venv;CI = requirements-dev 安装,版本由 constraints.txt 锁定)

| 包 | 版本 | 许可 |
|---|---|---|
| aiosqlite | 0.20.0 | OSI Approved :: MIT License |
| annotated-doc | 0.0.7 | MIT |
| annotated-types | 0.8.0 | MIT |
| antlr4-python3-runtime | 4.13.2 | BSD |
| anyio | 4.16.0 | MIT |
| apprise | 2.3.0 | BSD-2-Clause |
| argon2-cffi | 25.1.0 | MIT |
| argon2-cffi-bindings | 26.2.0 | MIT |
| bcrypt | 5.0.0 | Apache-2.0 |
| boolean.py | 5.0 | BSD-2-Clause |
| cabby | 0.1.23 | BSD License |
| CacheControl | 0.15.0 | Apache-2.0 |
| certifi | 2026.11.20 | MPL-2.0 |
| cffi | 2.1.1 | MIT-0 |
| charset-normalizer | 3.5.3 | MIT |
| click | 8.5.1 | BSD-3-Clause |
| colorlog | 6.12.0 | MIT License |
| cryptography | 50.0.2 | Apache-2.0 OR BSD-3-Clause |
| cyclonedx-python-lib | 11.14.0 | Apache-2.0 |
| defusedxml | 0.7.1 | PSFL |
| Deprecated | 3.0.1 | MIT |
| dnspython | 2.9.2 | ISC |
| email-validator | 2.3.0 | Unlicense |
| execnet | 2.1.2 | MIT |
| fastapi | 0.141.1 | MIT |
| fastapi-users | 15.0.5 | OSI Approved :: MIT License |
| fastapi-users-db-sqlalchemy | 7.0.0 | OSI Approved :: MIT License |
| filelock | 4.6.2 | MIT |
| furl | 2.1.4 | Unlicense |
| greenlet | 3.5.6 | MIT AND PSF-2.0 |
| h11 | 0.16.0 | MIT |
| httpcore | 1.0.9 | BSD-3-Clause |
| httptools | 0.9.0 | MIT |
| httpx | 0.28.1 | BSD-3-Clause |
| idna | 3.20 | BSD-3-Clause |
| iniconfig | 2.3.0 | MIT |
| jiter | 0.20.1 | MIT |
| libtaxii | 1.1.119 | BSD |
| license-expression | 30.4.4 | Apache-2.0 |
| limits | 5.8.0 | MIT |
| lmdb | 2.3.0 | OLDAP-2.8 |
| lxml | 6.1.3 | BSD-3-Clause |
| makefun | 1.16.0 | BSD 3-Clause |
| Markdown | 3.11.4 | BSD-3-Clause |
| markdown-it-py | 4.4.0 | OSI Approved :: MIT License |
| maxminddb | 3.3.0 | Apache-2.0 |
| mdurl | 0.1.2 | OSI Approved :: MIT License |
| mmdb_writer | 0.2.7 | OSI Approved :: MIT License |
| msgpack | 1.2.4 | Apache-2.0 |
| netaddr | 1.3.0 | BSD License |
| oauthlib | 4.0.1 | BSD-3-Clause |
| orderedmultidict | 1.0.2 | Unlicense |
| orjson | 3.11.9 | MPL-2.0 AND (Apache-2.0 OR MIT) |
| packageurl-python | 0.17.6 | MIT |
| packaging | 26.4 | Apache-2.0 OR BSD-2-Clause |
| pip | 26.2.1 | MIT |
| pip-requirements-parser | 32.0.1 | MIT |
| pip_api | 0.0.35 | Apache License
                        Version 2.0, January 2004
                     https://www.apache.org/licenses/

TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION

1. Definitions.

   "License" shall mean the terms and conditions for use, reproduction,
   and distribution as defined by Sections 1 through 9 of this document.

   "Licensor" shall mean the copyright owner or entity authorized by
   the copyright owner that is granting the License.

   "Legal Entity" shall mean the union of the acting entity and all
   other entities that control, are controlled by, or are under common
   control with that entity. For the purposes of this definition,
   "control" means (i) the power, direct or indirect, to cause the
   direction or management of such entity, whether by contract or
   otherwise, or (ii) ownership of fifty percent (50%) or more of the
   outstanding shares, or (iii) beneficial ownership of such entity.

   "You" (or "Your") shall mean an individual or Legal Entity
   exercising permissions granted by this License.

   "Source" form shall mean the preferred form for making modifications,
   including but not limited to software source code, documentation
   source, and configuration files.

   "Object" form shall mean any form resulting from mechanical
   transformation or translation of a Source form, including but
   not limited to compiled object code, generated documentation,
   and conversions to other media types.

   "Work" shall mean the work of authorship, whether in Source or
   Object form, made available under the License, as indicated by a
   copyright notice that is included in or attached to the work
   (an example is provided in the Appendix below).

   "Derivative Works" shall mean any work, whether in Source or Object
   form, that is based on (or derived from) the Work and for which the
   editorial revisions, annotations, elaborations, or other modifications
   represent, as a whole, an original work of authorship. For the purposes
   of this License, Derivative Works shall not include works that remain
   separable from, or merely link (or bind by name) to the interfaces of,
   the Work and Derivative Works thereof.

   "Contribution" shall mean any work of authorship, including
   the original version of the Work and any modifications or additions
   to that Work or Derivative Works thereof, that is intentionally
   submitted to Licensor for inclusion in the Work by the copyright owner
   or by an individual or Legal Entity authorized to submit on behalf of
   the copyright owner. For the purposes of this definition, "submitted"
   means any form of electronic, verbal, or written communication sent
   to the Licensor or its representatives, including but not limited to
   communication on electronic mailing lists, source code control systems,
   and issue tracking systems that are managed by, or on behalf of, the
   Licensor for the purpose of discussing and improving the Work, but
   excluding communication that is conspicuously marked or otherwise
   designated in writing by the copyright owner as "Not a Contribution."

   "Contributor" shall mean Licensor and any individual or Legal Entity
   on behalf of whom a Contribution has been received by Licensor and
   subsequently incorporated within the Work.

2. Grant of Copyright License. Subject to the terms and conditions of
   this License, each Contributor hereby grants to You a perpetual,
   worldwide, non-exclusive, no-charge, royalty-free, irrevocable
   copyright license to reproduce, prepare Derivative Works of,
   publicly display, publicly perform, sublicense, and distribute the
   Work and such Derivative Works in Source or Object form.

3. Grant of Patent License. Subject to the terms and conditions of
   this License, each Contributor hereby grants to You a perpetual,
   worldwide, non-exclusive, no-charge, royalty-free, irrevocable
   (except as stated in this section) patent license to make, have made,
   use, offer to sell, sell, import, and otherwise transfer the Work,
   where such license applies only to those patent claims licensable
   by such Contributor that are necessarily infringed by their
   Contribution(s) alone or by combination of their Contribution(s)
   with the Work to which such Contribution(s) was submitted. If You
   institute patent litigation against any entity (including a
   cross-claim or counterclaim in a lawsuit) alleging that the Work
   or a Contribution incorporated within the Work constitutes direct
   or contributory patent infringement, then any patent licenses
   granted to You under this License for that Work shall terminate
   as of the date such litigation is filed.

4. Redistribution. You may reproduce and distribute copies of the
   Work or Derivative Works thereof in any medium, with or without
   modifications, and in Source or Object form, provided that You
   meet the following conditions:

   (a) You must give any other recipients of the Work or
       Derivative Works a copy of this License; and

   (b) You must cause any modified files to carry prominent notices
       stating that You changed the files; and

   (c) You must retain, in the Source form of any Derivative Works
       that You distribute, all copyright, patent, trademark, and
       attribution notices from the Source form of the Work,
       excluding those notices that do not pertain to any part of
       the Derivative Works; and

   (d) If the Work includes a "NOTICE" text file as part of its
       distribution, then any Derivative Works that You distribute must
       include a readable copy of the attribution notices contained
       within such NOTICE file, excluding those notices that do not
       pertain to any part of the Derivative Works, in at least one
       of the following places: within a NOTICE text file distributed
       as part of the Derivative Works; within the Source form or
       documentation, if provided along with the Derivative Works; or,
       within a display generated by the Derivative Works, if and
       wherever such third-party notices normally appear. The contents
       of the NOTICE file are for informational purposes only and
       do not modify the License. You may add Your own attribution
       notices within Derivative Works that You distribute, alongside
       or as an addendum to the NOTICE text from the Work, provided
       that such additional attribution notices cannot be construed
       as modifying the License.

   You may add Your own copyright statement to Your modifications and
   may provide additional or different license terms and conditions
   for use, reproduction, or distribution of Your modifications, or
   for any such Derivative Works as a whole, provided Your use,
   reproduction, and distribution of the Work otherwise complies with
   the conditions stated in this License.

5. Submission of Contributions. Unless You explicitly state otherwise,
   any Contribution intentionally submitted for inclusion in the Work
   by You to the Licensor shall be under the terms and conditions of
   this License, without any additional terms or conditions.
   Notwithstanding the above, nothing herein shall supersede or modify
   the terms of any separate license agreement you may have executed
   with Licensor regarding such Contributions.

6. Trademarks. This License does not grant permission to use the trade
   names, trademarks, service marks, or product names of the Licensor,
   except as required for reasonable and customary use in describing the
   origin of the Work and reproducing the content of the NOTICE file.

7. Disclaimer of Warranty. Unless required by applicable law or
   agreed to in writing, Licensor provides the Work (and each
   Contributor provides its Contributions) on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
   implied, including, without limitation, any warranties or conditions
   of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A
   PARTICULAR PURPOSE. You are solely responsible for determining the
   appropriateness of using or redistributing the Work and assume any
   risks associated with Your exercise of permissions under this License.

8. Limitation of Liability. In no event and under no legal theory,
   whether in tort (including negligence), contract, or otherwise,
   unless required by applicable law (such as deliberate and grossly
   negligent acts) or agreed to in writing, shall any Contributor be
   liable to You for damages, including any direct, indirect, special,
   incidental, or consequential damages of any character arising as a
   result of this License or out of the use or inability to use the
   Work (including but not limited to damages for loss of goodwill,
   work stoppage, computer failure or malfunction, or any and all
   other commercial damages or losses), even if such Contributor
   has been advised of the possibility of such damages.

9. Accepting Warranty or Additional Liability. While redistributing
   the Work or Derivative Works thereof, You may choose to offer,
   and charge a fee for, acceptance of support, warranty, indemnity,
   or other liability obligations and/or rights consistent with this
   License. However, in accepting such obligations, You may act only
   on Your own behalf and on Your sole responsibility, not on behalf
   of any other Contributor, and only if You agree to indemnify,
   defend, and hold each Contributor harmless for any liability
   incurred by, or claims asserted against, such Contributor by reason
   of your accepting any such warranty or additional liability. |
| pip_audit | 2.10.1 | OSI Approved :: Apache Software License |
| platformdirs | 4.16.0 | MIT |
| pluggy | 1.6.0 | MIT |
| psutil | 6.1.0 | BSD-3-Clause |
| pwdlib | 0.3.0 | OSI Approved :: MIT License |
| py-serializable | 2.2.0 | Apache-2.0 |
| pycparser | 3.12 | BSD-3-Clause |
| pydantic | 2.14.4 | MIT |
| pydantic_core | 2.50.5 | MIT |
| Pygments | 2.20.0 | BSD-2-Clause |
| PyJWT | 2.15.0 | MIT |
| pymispwarninglists | 1.7.0 | BSD-3-Clause |
| pyparsing | 3.3.4 | MIT |
| pytest | 9.0.3 | MIT |
| pytest-xdist | 3.9.0 | MIT |
| python-dateutil | 4.0.0 | BSD-3-Clause |
| python-dotenv | 1.2.2 | BSD-3-Clause |
| python-multipart | 0.0.32 | Apache-2.0 |
| pytz | 2026.6 | MIT |
| PyYAML | 6.0.4 | MIT |
| requests | 2.34.2 | Apache-2.0 |
| requests-oauthlib | 2.0.0 | ISC |
| rich | 15.0.0 | MIT |
| simplejson | 4.3.0 | MIT OR AFL-2.1 |
| six | 1.17.0 | MIT |
| slowapi | 0.1.10 | MIT |
| sortedcontainers | 2.4.0 | Apache 2.0 |
| SQLAlchemy | 2.0.58 | MIT |
| starlette | 1.6.0 | BSD-3-Clause |
| stix2 | 3.0.2 | BSD |
| stix2-patterns | 2.1.2 | OSI Approved :: BSD License |
| tomli | 2.5.0 | MIT |
| tomli_w | 1.2.0 | OSI Approved :: MIT License |
| typing-inspection | 0.4.5 | MIT |
| typing_extensions | 4.16.0 | PSF-2.0 |
| tzdata | 2026.6 | Apache-2.0 |
| urllib3 | 2.8.0 | MIT |
| uvicorn | 0.34.2 | BSD-3-Clause |
| uvloop | 0.23.0 | MIT License |
| vibium | 26.11.16 | Apache-2.0 |
| vibium-linux-x64 | 26.11.16 | Apache-2.0 |
| watchfiles | 1.3.0 | MIT |
| websockets | 17.4 | BSD-3-Clause |
| wrapt | 2.5.2 | BSD-2-Clause |
