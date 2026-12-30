# Where .pnp.cjs was copied from

- Source repository: <https://github.com/aurora-is-near/rainbow-bridge-client>
- Pinned commit: de0c26437c62291e7aeeb3d4e64bcadc74c81ecc
- Path in repository: `.pnp.cjs`
- Permalink: <https://github.com/aurora-is-near/rainbow-bridge-client/blob/de0c26437c62291e7aeeb3d4e64bcadc74c81ecc/.pnp.cjs>
- License of the repository (SPDX): MIT AND Apache-2.0, from "license": "(MIT AND Apache-2.0)" in the root package.json at the pinned commit, with the texts in LICENSE (MIT) and LICENSE-APACHE (Apache-2.0)
- Retrieved: 2026-12-08
- File size: 788267 bytes
- Tool version: package.json "packageManager": "yarn@4.0.2"
- Covers: Yarn 4.0.2 PnP loader (.pnp.cjs) with the runtime state in const RAW_RUNTIME_STATE, workspace monorepo
- Copyright line of the repository: none in the repository's LICENSE or LICENSE-APACHE file, and the repository has no NOTICE file
- Bundled component: Yarn's Plug'n'Play runtime, generated into the file by Yarn from yarnpkg/berry (<https://github.com/yarnpkg/berry>), BSD-2-Clause, Copyright (c) 2016-present, Yarn Contributors. The file has no notice for it.
- Bundled component: a WebAssembly build of libzip from @yarnpkg/libzip (BSD-2-Clause, part of yarnpkg/berry), embedded as base64. libzip itself is BSD-3-Clause, Copyright (C) Dieter Baron and Thomas Klausner. The file has no notice for either.
- Bundled component: zlib-ng 2.1.2 (<https://github.com/zlib-ng/zlib-ng/tree/2.1.2>), statically linked into the libzip WebAssembly build in zlib-compat mode, per ZLIB_VERSION=2.1.2 in yarnpkg/berry's packages/yarnpkg-libzip/artifacts/build.sh at @yarnpkg/cli/4.0.2 (<https://github.com/yarnpkg/berry/blob/@yarnpkg/cli/4.0.2/packages/yarnpkg-libzip/artifacts/build.sh>), and the decoded WebAssembly contains the version string "1.2.13.zlib-ng". zlib-ng is under the zlib license (SPDX: Zlib), (C) 1995-2013 Jean-loup Gailly and Mark Adler (<https://github.com/zlib-ng/zlib-ng/blob/2.1.2/LICENSE.md>). The file has no notice for it.
- Bundled component: the Emscripten 2.0.22 JavaScript runtime around the libzip WebAssembly build, per EMSDK_VERSION=2.0.22 in yarnpkg/berry's packages/yarnpkg-libzip/artifacts/build.sh at @yarnpkg/cli/4.0.2 (<https://github.com/yarnpkg/berry/blob/@yarnpkg/cli/4.0.2/packages/yarnpkg-libzip/artifacts/build.sh>). Emscripten is dual-licensed MIT or University of Illinois/NCSA (SPDX: MIT OR NCSA), Copyright (c) 2010-2014 Emscripten authors (<https://github.com/emscripten-core/emscripten/blob/2.0.22/LICENSE>). The file has no notice for it.
- Bundled component: musl libc, from Emscripten 2.0.22's system/lib/libc/musl, linked into the libzip WebAssembly build, whose decoded WebAssembly contains musl's `strerror` and `printf` strings. musl is MIT, Copyright © 2005-2014 Rich Felker, et al. (<https://github.com/emscripten-core/emscripten/blob/2.0.22/system/lib/libc/musl/COPYRIGHT>). The file has no notice for it.
- Bundled component: code derived from Node.js, under an MIT notice in the file, "Copyright Node.js contributors. All rights reserved."
- Bundled component: the option-parsing code (getOptionValue, parseArgv) that follows a second MIT notice in the file, "Copyright (c) 2014 Blake Embrey (`hello@blakeembrey.com`)".
- Bundled component: the `arg` package (<https://github.com/vercel/arg>), MIT, Copyright (c) 2021 Vercel, Inc. The file has no notice for it.

## License

The root package.json of the source repository declares `(MIT AND Apache-2.0)` at the pinned commit, so the copied file is used under both licenses. Its `LICENSE` at the pinned commit states the MIT License with no copyright line:

> Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

Its `LICENSE-APACHE` at the pinned commit is the Apache License, Version 2.0, text without the appendix, at <https://github.com/aurora-is-near/rainbow-bridge-client/blob/de0c26437c62291e7aeeb3d4e64bcadc74c81ecc/LICENSE-APACHE>, and the repository has no NOTICE file. The license's standard notice, with no copyright owner named in the repository:

> Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License. You may obtain a copy of the License at
>
> <http://www.apache.org/licenses/LICENSE-2.0>
>
> Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions and limitations under the License.

The full Apache License 2.0 text is also in [`LICENSE-Apache-2.0.txt`](../../LICENSE-Apache-2.0.txt), copied from salir-se/grokbot-bitwarden's `LICENSE` at its pinned commit. Sections 1 to 9, the terms, are the same word for word in every Apache-2.0 license file of these sources.

## Bundled component notices

The file has no notice for the components below except where it says so. Each notice is quoted from the component's own repository at the ref named, or from the file.

### Yarn's Plug'n'Play runtime and @yarnpkg/libzip

Both are part of yarnpkg/berry, whose `LICENSE.md` at `@yarnpkg/cli/4.0.2` (<https://github.com/yarnpkg/berry/blob/@yarnpkg/cli/4.0.2/LICENSE.md>) states the BSD-2-Clause license. @yarnpkg/libzip's `package.json` there says `BSD-2-Clause` and the package has no license file of its own.

> BSD 2-Clause License
>
> Copyright (c) 2016-present, Yarn Contributors. All rights reserved.
>
> Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:
>
> 1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
>
> 2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.
>
> THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

### libzip

`build.sh` at `@yarnpkg/cli/4.0.2` builds arcanis/libzip, a libzip fork, at `LIBZIP_COMMIT=664462465d2730d51f04437c90ed7ebcbe19a36f`. Its `LICENSE` at that commit (<https://github.com/arcanis/libzip/blob/664462465d2730d51f04437c90ed7ebcbe19a36f/LICENSE>):

> Copyright (C) 1999-2019 Dieter Baron and Thomas Klausner
>
> The authors can be contacted at <libzip@nih.at>
>
> Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:
>
> 1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
>
> 2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.
>
> 3. The names of the authors may not be used to endorse or promote products derived from this software without specific prior written permission.
>
> THIS SOFTWARE IS PROVIDED BY THE AUTHORS \`\`AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

### zlib-ng 2.1.2

zlib-ng's `LICENSE.md` at the `2.1.2` tag (<https://github.com/zlib-ng/zlib-ng/blob/2.1.2/LICENSE.md>):

> (C) 1995-2013 Jean-loup Gailly and Mark Adler
>
> This software is provided 'as-is', without any express or implied warranty. In no event will the authors be held liable for any damages arising from the use of this software.
>
> Permission is granted to anyone to use this software for any purpose, including commercial applications, and to alter it and redistribute it freely, subject to the following restrictions:
>
> 1. The origin of this software must not be misrepresented; you must not claim that you wrote the original software. If you use this software in a product, an acknowledgment in the product documentation would be appreciated but is not required.
>
> 2. Altered source versions must be plainly marked as such, and must not be misrepresented as being the original software.
>
> 3. This notice may not be removed or altered from any source distribution.

### Emscripten 2.0.22

Emscripten's `LICENSE` at the `2.0.22` tag (<https://github.com/emscripten-core/emscripten/blob/2.0.22/LICENSE>), in full:

> Emscripten is available under 2 licenses, the MIT license and the University of Illinois/NCSA Open Source License.
>
> Both are permissive open source licenses, with little if any practical difference between them.
>
> The reason for offering both is that (1) the MIT license is well-known, while (2) the University of Illinois/NCSA Open Source License allows Emscripten's code to be integrated upstream into LLVM, which uses that license, should the opportunity arise.
>
> The full text of both licenses follows.
>
> ==============================================================================
>
> Copyright (c) 2010-2014 Emscripten authors, see AUTHORS file.
>
> Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
>
> ==============================================================================
>
> Copyright (c) 2010-2014 Emscripten authors, see AUTHORS file. All rights reserved.
>
> Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal with the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
>
> Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimers.
>
> Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimers in the documentation and/or other materials provided with the distribution.
>
> Neither the names of Mozilla, nor the names of its contributors may be used to endorse or promote products derived from this Software without specific prior written permission.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE CONTRIBUTORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS WITH THE SOFTWARE.
>
> ==============================================================================
>
> This program uses portions of Node.js source code located in src/library_path.js, in accordance with the terms of the MIT license. Node's license follows:
>
> """
>
> Copyright Joyent, Inc. and other Node contributors. All rights reserved. Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
>
> """
>
> The musl libc project is bundled in this repo, and it has the MIT license, see system/lib/libc/musl/COPYRIGHT
>
> The third_party/ subdirectory contains code with other licenses. None of it is used by default, but certain options use it (e.g., the optional closure compiler flag will run closure compiler from third_party/).

### musl libc, from Emscripten 2.0.22

The libzip WebAssembly build links Emscripten's libc, which Emscripten builds from musl, and the decoded WebAssembly contains musl's strings, such as "No error information" and "Illegal byte sequence" from its `strerror` table and `-+   0X0x` from its `printf`. Emscripten's `system/lib/libc/musl/COPYRIGHT` at the `2.0.22` tag (<https://github.com/emscripten-core/emscripten/blob/2.0.22/system/lib/libc/musl/COPYRIGHT>), in full:

> musl as a whole is licensed under the following standard MIT license:
>
> \----------------------------------------------------------------------
>
> Copyright © 2005-2014 Rich Felker, et al.
>
> Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
>
> \----------------------------------------------------------------------
>
> Authors/contributors include:
>
> Alex Dowad\
> Alexander Monakov\
> Anthony G. Basile\
> Arvid Picciani\
> Bobby Bingham\
> Boris Brezillon\
> Brent Cook\
> Chris Spiegel\
> Clément Vasseur\
> Daniel Micay\
> Denys Vlasenko\
> Emil Renner Berthing\
> Felix Fietkau\
> Felix Janda\
> Gianluca Anzolin\
> Hauke Mehrtens\
> Hiltjo Posthuma\
> Isaac Dunham\
> Jaydeep Patil\
> Jens Gustedt\
> Jeremy Huntwork\
> Jo-Philipp Wich\
> Joakim Sindholt\
> John Spencer\
> Josiah Worcester\
> Justin Cormack\
> Khem Raj\
> Kylie McClain\
> Luca Barbato\
> Luka Perkov\
> M Farkas-Dyck (Strake)\
> Mahesh Bodapati\
> Michael Forney\
> Natanael Copa\
> Nicholas J. Kain\
> orc\
> Pascal Cuoq\
> Petr Hosek\
> Pierre Carrier\
> Rich Felker\
> Richard Pennington\
> Shiz\
> sin\
> Solar Designer\
> Stefan Kristiansson\
> Szabolcs Nagy\
> Timo Teräs\
> Trutz Behn\
> Valentin Ochs\
> William Haddon
>
> Portions of this software are derived from third-party works licensed under terms compatible with the above MIT license:
>
> The TRE regular expression implementation (src/regex/reg\* and src/regex/tre\*) is Copyright © 2001-2008 Ville Laurikari and licensed under a 2-clause BSD license (license text in the source files). The included version has been heavily modified by Rich Felker in 2012, in the interests of size, simplicity, and namespace cleanliness.
>
> Much of the math library code (src/math/\* and src/complex/\*) is Copyright © 1993,2004 Sun Microsystems or Copyright © 2003-2011 David Schultz or Copyright © 2003-2009 Steven G. Kargl or Copyright © 2003-2009 Bruce D. Evans or Copyright © 2008 Stephen L. Moshier and labelled as such in comments in the individual source files. All have been licensed under extremely permissive terms.
>
> The ARM memcpy code (src/string/arm/memcpy_el.S) is Copyright © 2008 The Android Open Source Project and is licensed under a two-clause BSD license. It was taken from Bionic libc, used on Android.
>
> The implementation of DES for crypt (src/crypt/crypt_des.c) is Copyright © 1994 David Burren. It is licensed under a BSD license.
>
> The implementation of blowfish crypt (src/crypt/crypt_blowfish.c) was originally written by Solar Designer and placed into the public domain. The code also comes with a fallback permissive license for use in jurisdictions that may not recognize the public domain.
>
> The smoothsort implementation (src/stdlib/qsort.c) is Copyright © 2011 Valentin Ochs and is licensed under an MIT-style license.
>
> The BSD PRNG implementation (src/prng/random.c) and XSI search API (src/search/\*.c) functions are Copyright © 2011 Szabolcs Nagy and licensed under following terms: "Permission to use, copy, modify, and/or distribute this code for any purpose with or without fee is hereby granted. There is no warranty."
>
> The x86_64 port was written by Nicholas J. Kain and is licensed under the standard MIT terms.
>
> The mips and microblaze ports were originally written by Richard Pennington for use in the ellcc project. The original code was adapted by Rich Felker for build system and code conventions during upstream integration. It is licensed under the standard MIT terms.
>
> The mips64 port was contributed by Imagination Technologies and is licensed under the standard MIT terms.
>
> The powerpc port was also originally written by Richard Pennington, and later supplemented and integrated by John Spencer. It is licensed under the standard MIT terms.
>
> All other files which have no copyright comments are original works produced specifically for use as part of this library, written either by Rich Felker, the main author of the library, or by one or more contibutors listed above. Details on authorship of individual files can be found in the git version control history of the project. The omission of copyright and license comments in each file is in the interest of source tree size.
>
> In addition, permission is hereby granted for all public header files (include/\* and arch/\*/bits/\*) and crt files intended to be linked into applications (crt/\*, ldso/dlstart.c, and arch/\*/crt_arch.h) to omit the copyright notice and permission notice otherwise required by the license, and to use these files without any requirement of attribution. These files include substantial contributions from:
>
> Bobby Bingham\
> John Spencer\
> Nicholas J. Kain\
> Rich Felker\
> Richard Pennington\
> Stefan Kristiansson\
> Szabolcs Nagy
>
> all of whom have explicitly granted such permission.
>
> This file previously contained text expressing a belief that most of the files covered by the above exception were sufficiently trivial not to be subject to copyright, resulting in confusion over whether it negated the permissions granted in the license. In the spirit of permissive licensing, and of not having licensing issues being an obstacle to adoption, that text has been removed.

### Node.js

Code derived from Node.js, under an MIT notice in the file. The notice as the file has it, lines 15315 to 15333:

> Copyright Node.js contributors. All rights reserved.
>
> Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

### Blake Embrey's option parser

The option-parsing code (getOptionValue, parseArgv), under an MIT notice in the file. The notice as the file has it, lines 15904 to 15924:

> The MIT License (MIT)
>
> Copyright (c) 2014 Blake Embrey (hello\@blakeembrey.com)
>
> Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

### arg 5.0.2

Yarn 4.0.2's `yarn.lock` at `@yarnpkg/cli/4.0.2` resolves `arg@npm:^5.0.2` to 5.0.2. arg's `LICENSE.md` at the `5.0.2` tag (<https://github.com/vercel/arg/blob/5.0.2/LICENSE.md>):

> The MIT License (MIT)
>
> Copyright (c) 2021 Vercel, Inc.
>
> Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
