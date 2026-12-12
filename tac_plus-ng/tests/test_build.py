"""configure and the makefiles, in a copy of the files they need: a run in the source tree would clean its build."""

import glob
import os
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

from tactest import SOURCE

MAKE = shutil.which("gmake") or shutil.which("make")
CC = shutil.which("gcc") or shutil.which("clang")


@unittest.skipUnless(shutil.which("perl") and MAKE, "no perl or no make")
class BuildTree(unittest.TestCase):
    """A directory with configure, Makefile.inc and the given files of the source tree."""

    FILES = ()

    def tree(self):
        top = tempfile.mkdtemp(prefix="tactest-build-")
        self.addCleanup(shutil.rmtree, top)
        for name in ("configure", "Makefile.inc", "misc/gitbranch.sh", *self.FILES):
            os.makedirs(os.path.join(top, os.path.dirname(name)), exist_ok=True)
            shutil.copy2(os.path.join(SOURCE, name), os.path.join(top, name))
        # configure writes spawnd/perl/Makefile.PL
        os.makedirs(os.path.join(top, "spawnd", "perl"))
        return top

    def configure(self, top, *args, env=None):
        """The variables of the Makefile.inc that configure writes."""
        for d in args:
            if not d.startswith("-"):
                os.makedirs(os.path.join(top, d), exist_ok=True)
        p = subprocess.run(["perl", "configure", *args], cwd=top, capture_output=True, text=True, timeout=300,
                           env=env, check=False)
        self.assertEqual(p.returncode, 0, p.stdout[-2000:] + p.stderr[-2000:])
        (out,) = (f for f in glob.glob(os.path.join(top, "build", "Makefile.inc.*")) if not f.endswith(".bak"))
        with open(out) as f:
            return dict(line.rstrip("\n").split("=", 1) for line in f if "=" in line and not line.startswith("#"))

    def options(self, top, *args, env=None):
        """The compiler and linker options (-I, -L, rpath, -D) that configure writes, in any variable."""
        return [w for value in self.configure(top, *args, env=env).values() for w in value.split() if w.startswith("-")]


class Configure(BuildTree):

    def test_freeradius_alias_changes_only_the_option_name(self):
        """--with-freeradius* is an alias of --with-freeradius-client*: a value with "-freeradius" stays as it is."""
        v = self.configure(self.tree(), "--prefix=/opt/tacplus-freeradius",
                           "--with-freeradius-include=/opt/radius-freeradius/include", "tac_plus-ng")
        self.assertEqual(v["DEST"], "/opt/tacplus-freeradius")
        self.assertIn("-I/opt/radius-freeradius/include", v["INC"].split())
        self.assertEqual(v["WITH_FREERADIUS_CLIENT"], "1")

    def test_without_freeradius(self):
        v = self.configure(self.tree(), "--without-freeradius", "tac_plus-ng")
        self.assertEqual(v["WITH_FREERADIUS_CLIENT"], "0")

    def test_no_system_directories(self):
        """No -I, -L or rpath of a system directory: a -L there comes before the -L of a library."""
        for args in (("--with-execinfo", "--with-ssl=/usr", "--with-pcre2=/opt/tactest-pcre2"), ("--with-zlib=/usr/",)):
            with self.subTest(args=args):
                words = self.options(self.tree(), *args, "tac_plus-ng")
                self.assertEqual([w for w in words if w in ("-I/usr/include", "-I/usr//include")
                                  or w.endswith(("/usr/lib", "/usr//lib"))], [])
        self.assertIn("-I/opt/tactest-pcre2/include", self.options(self.tree(), "--with-pcre2=/opt/tactest-pcre2",
                                                                 "tac_plus-ng"))

    def test_other_directories_stay(self):
        """/usr/lib64 (the loader of a multiarch system does not search it) and a CPATH directory keep -L and -I."""
        words = self.options(self.tree(), "--with-zlib-lib=/usr/lib64", "--with-zlib-include=/opt/tactest-zlib/include",
                           "tac_plus-ng")
        self.assertIn("-L/usr/lib64", words)
        # the rpath
        self.assertTrue([w for w in words if w.endswith("/usr/lib64") and not w.startswith("-L")], words)
        top = self.tree()
        inc = os.path.join(top, "opt", "include")
        os.makedirs(inc)
        # a later make can run without CPATH
        self.assertIn(f"-I{inc}", self.options(top, f"--with-pcre2-include={inc}", "tac_plus-ng",
                                             env=dict(os.environ, CPATH=inc, C_INCLUDE_PATH=inc)))

    @unittest.skipUnless(CC, "no gcc or clang")
    def test_include_directories_of_the_compiler(self):
        """A "cc -isystem" directory gets no -I but keeps its -L."""
        top = self.tree()
        sdk = os.path.join(top, "sdk")
        os.makedirs(sdk)
        words = self.options(top, f"--with-cc={CC} -isystem {sdk}", f"--with-zlib-include={sdk}", f"--with-zlib-lib={sdk}",
                           "tac_plus-ng")
        self.assertNotIn(f"-I{sdk}", words)
        self.assertIn(f"-L{sdk}", words)

    @unittest.skipUnless(CC, "no gcc or clang")
    def test_include_directories_in_another_language(self):
        """A compiler that translates "#include <...> search starts here:": configure still reads its directories."""
        top = self.tree()
        sdk = os.path.join(top, "sdk")
        bindir = os.path.join(top, "tactest-bin")
        os.makedirs(sdk)
        os.makedirs(bindir)
        cc = os.path.join(bindir, "tactest-cc")
        # as the gettext of gcc: the heading in German, unless LC_ALL is C
        with open(cc, "w") as f:
            f.write(f'#!/bin/sh\ncase "$LC_ALL $*" in\nC\\ *) ;;\n*-Wp,-v*) {{ {shlex.quote(CC)} "$@" 2>&1 1>&3 | '
                    "sed 's/^#include <...> search starts here:/#include <...> Suche beginnt hier:/' 1>&2; } 3>&1; "
                    f'exit 0 ;;\nesac\nexec {shlex.quote(CC)} "$@"\n')
        os.chmod(cc, 0o755)
        env = dict({k: v for k, v in os.environ.items() if k not in ("LC_ALL", "CC")}, LANG="de_DE.UTF-8")
        words = self.options(top, f"--with-cc={cc} -isystem {sdk}", f"--with-zlib-include={sdk}",
                           "--with-zlib-lib=/opt/tactest-zlib/lib", "tac_plus-ng", env=env)
        self.assertNotIn(f"-I{sdk}", words)

    def test_pkg_config_with_more_than_one_directory(self):
        """pkg-config gives two -L and two -I: each directory gets its -L and rpath, the system ones none."""
        top = self.tree()
        bin_dir = os.path.join(top, "bin")
        os.makedirs(bin_dir)
        # the other packages go to the real pkg-config: a PCRE2 that only pkg-config finds stays found
        real = shutil.which("pkg-config")
        other = f'exec {shlex.quote(real)} "$@"' if real else "exit 1"
        with open(os.path.join(bin_dir, "pkg-config"), "w") as f:
            f.write('#!/bin/sh\ncase "$1 $2" in\n"--exists zlib") exit 0 ;;\n'
                    '"--libs-only-L zlib") echo "-L/usr/lib -L/opt/tactest-sdk/lib" ;;\n'
                    '"--cflags-only-I zlib") echo "-I/usr/include -I/opt/tactest-sdk/include" ;;\n'
                    f"*) {other} ;;\nesac\n")
        os.chmod(os.path.join(bin_dir, "pkg-config"), 0o755)
        words = self.options(top, "tac_plus-ng", env=dict(os.environ, PATH=bin_dir + os.pathsep + os.environ["PATH"]))
        self.assertIn("-L/opt/tactest-sdk/lib", words)
        self.assertIn("-I/opt/tactest-sdk/include", words)
        # the rpath
        self.assertTrue([w for w in words if w.endswith("/opt/tactest-sdk/lib") and not w.startswith("-L")], words)
        self.assertEqual([w for w in words if w == "-I/usr/include" or w.endswith("/usr/lib")], [])

    @unittest.skipUnless(CC, "no gcc or clang")
    def test_compiler_command_stays(self):
        """configure keeps the compiler command of --with-cc or CC: another name, flags."""
        bindir = tempfile.mkdtemp(prefix="tactest-bin-")
        self.addCleanup(shutil.rmtree, bindir)
        with open(os.path.join(bindir, "tactest-cc"), "w") as f:
            f.write(f'#!/bin/sh\nexec {shlex.quote(CC)} "$@"\n')
        os.chmod(os.path.join(bindir, "tactest-cc"), 0o755)
        env = dict({k: v for k, v in os.environ.items() if k != "CC"}, PATH=bindir + os.pathsep + os.environ["PATH"])
        for args, cc, want in (
                (("--with-cc=tactest-cc",), None, "tactest-cc"),
                ((), "tactest-cc", "tactest-cc"),
                (("--with-cc=tactest-cc -O1",), None, "tactest-cc -O1"),
                (("--asan",), "tactest-cc", "tactest-cc -fsanitize=address")):
            with self.subTest(args=args, CC=cc):
                v = self.configure(self.tree(), *args, "tac_plus-ng", env=dict(env, CC=cc) if cc else env)
                self.assertEqual(v["CC"], want)

    def test_rpath_of_another_lib_directory(self):
        """A lib directory that is not <prefix>/lib: only its absolute rpath, no $ORIGIN path."""
        v = self.configure(self.tree(), "--prefix=/opt/tactest-origin", "--libarchdir=/opt/tactest-origin/lib64", "mavis")
        words = [w for value in v.values() for w in value.split()]
        self.assertEqual([w for w in words if "ORIGIN" in w], [])
        # the rpath option
        self.assertTrue([w for w in words if w.startswith("-") and not w.startswith("-L")
                         and w.endswith("/opt/tactest-origin/lib64")], words)

    def test_without_and_with(self):
        """--without-X with an option that enables X: configure stops and names both options, in each order."""
        for without, option, name in (
                ("--without-ssl", "--with-ssl-include=/opt/tactest-ssl/include", "--with-ssl-include"),
                ("--without-ssl", "--with-ssl-lib=/opt/tactest-ssl/lib", "--with-ssl-lib"),
                ("--without-ssl", "--with-ssl=/opt/tactest-ssl", "--with-ssl"),
                ("--without-ssl", "--with-ssl", "--with-ssl"),
                ("--without-freeradius", "--with-freeradius-client-include=/opt/tactest-frc/include",
                 "--with-freeradius_client-include")):
            for args in ((without, option), (option, without)):
                with self.subTest(args=args):
                    p = subprocess.run(["perl", "configure", *args, "mavis"], cwd=self.tree(), capture_output=True,
                                       text=True, timeout=300, check=False)
                    self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
                    self.assertIn(f"{without.replace('freeradius', 'freeradius_client')} and {name}: "
                                  "use only one of them.", p.stderr)

    def test_option_is_no_directory(self):
        """The option after --with-X-include or --with-X-lib is not its directory: configure stops."""
        for option in ("--with-ssl-include", "--with-ssl-lib"):
            with self.subTest(option=option):
                p = subprocess.run(["perl", "configure", option, "--without-doc", "mavis"], cwd=self.tree(),
                                   capture_output=True, text=True, timeout=300, check=False)
                self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertIn(f"{option}: a directory is missing.", p.stderr)

    @unittest.skipUnless(CC, "no gcc or clang")
    def test_ldap_probe_uses_ldap_include(self):
        """The OpenLDAP 2.5 probe compiles with the ldap.h of --with-ldap-include, not with a system ldap.h."""
        top = self.tree()
        inc, lib = os.path.join(top, "tactest-ldap", "include"), os.path.join(top, "tactest-ldap", "lib")
        os.makedirs(inc)
        os.makedirs(lib)
        # only this ldap.h names the symbol of the library: a system ldap.h does not link
        with open(os.path.join(inc, "ldap.h"), "w") as f:
            f.write("typedef struct ldap LDAP;\n#define ldap_connect tactest_ldap_connect\nint ldap_connect(LDAP *);\n")
        with open(os.path.join(lib, "ldap.c"), "w") as f:
            f.write('#include "../include/ldap.h"\nint ldap_connect(LDAP *l) { return l != 0; }\n')
        subprocess.run([CC, "-shared", "-fPIC", "-o", os.path.join(lib, "libldap.so"), os.path.join(lib, "ldap.c")],
                       check=True, timeout=300)
        words = self.options(top, f"--with-cc={CC}", f"--with-ldap-include={inc}", f"--with-ldap-lib={lib}", "mavis")
        self.assertIn("-DWITH_LDAP", words)


class Makefiles(BuildTree):

    FILES = ("GNUmakefile", "Makefile.doc", "mavis/Makefile.obj", "spawnd/extra/etc_init.d_spawnd",
             "tac_plus-ng/extra/GNUmakefile")

    def make(self, top, *args, cwd=None, env=None):
        return subprocess.run([MAKE, "-r", "BASE=" + top, *args], cwd=cwd or top, capture_output=True, text=True,
                              timeout=300, env=env, check=False)

    def test_failed_recipe_leaves_no_target(self):
        """With a sed command that fails (the init script rule had one), the next make must not take the empty file."""
        top = self.tree()
        self.configure(top, "tac_plus-ng")
        extra = os.path.join(top, "tac_plus-ng", "extra")
        with open(os.path.join(extra, "GNUmakefile")) as f:
            text = f.read()
        with open(os.path.join(extra, "GNUmakefile"), "w") as f:
            f.write(text.replace("s/spawnd/tac_plus-ng/g", "s/spawnd/tac_plus-ng/-ngg"))
        for attempt in (1, 2):
            with self.subTest(attempt=attempt):
                p = self.make(top, cwd=extra)
                self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertFalse(os.path.exists(os.path.join(extra, "etc_init.d_tac_plus-ng")))

    def test_failed_link_update_keeps_the_library(self):
        """make install_lib: a failed update of the libmavis links must not remove the library it installed."""
        top = self.tree()
        v = self.configure(top, "mavis")
        (inc,) = (f for f in glob.glob(os.path.join(top, "build", "Makefile.inc.*")) if not f.endswith(".bak"))
        od = os.path.join(top, "build", os.path.basename(inc).removeprefix("Makefile.inc."), "mavis")
        os.makedirs(od)
        with open(os.path.join(od, "libmavis.so"), "w") as f:
            f.write("new\n")
        lib = os.path.join(top, "root") + v["LIBARCHDIR_DEST"]
        # "mv libmavis.so.new libmavis.so" fails: it cannot replace the directory libmavis.so/libmavis.so.new
        os.makedirs(os.path.join(lib, "libmavis.so", "libmavis.so.new", "x"))
        p = self.make(top, "-f", os.path.join(top, "mavis", "Makefile.obj"), "-C", od, "-o", "libmavis.so",
                      "INSTALLROOT=" + os.path.join(top, "root"), "install_lib")
        self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertTrue(os.path.isfile(os.path.join(lib, "libmavis.so.0.1")), p.stdout + p.stderr)

    def test_documentation_is_installed_after_it_is_built(self):
        """make -j install_doc: the copy into INSTALLROOT waits for build_doc, which writes the files it copies.

        tactester has no railroad diagrams: it does not stop the install.
        """
        for dirs in ("mavis", "mavis tactester"):
            with self.subTest(dirs=dirs):
                top = self.tree()
                docdir = self.configure(top, "mavis")["DOCDIR_DEST"]
                for d in ("doc/images", "doc/railroad/mavis", "mavis/doc", "bin"):
                    os.makedirs(os.path.join(top, d))
                with open(os.path.join(top, "doc", "railroad", "mavis", "old.svg"), "w"):
                    pass
                # build_doc runs "xvfb-run make ..." for each directory: this one writes the output a second later
                fake = os.path.join(top, "bin", "xvfb-run")
                with open(fake, "w") as f:
                    f.write(f"#!/bin/sh\nsleep 1\ncd {shlex.quote(top)}/doc && echo new > mavis.html"
                            " && echo new > railroad/mavis/new.svg\n")
                os.chmod(fake, os.stat(fake).st_mode | stat.S_IXUSR)
                root = os.path.join(top, "root")
                env = dict(os.environ, PATH=os.path.join(top, "bin") + os.pathsep + os.environ["PATH"])
                p = self.make(top, "-j4", "WITH_DOC=1", f"DIRS={dirs}", "INSTALLROOT=" + root, "install_doc",
                              env=env)
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertTrue(os.path.exists(root + docdir + "/mavis.html"), p.stdout + p.stderr)
                self.assertTrue(os.path.exists(root + docdir + "/railroad/mavis/new.svg"), p.stdout + p.stderr)

    def test_failed_manual_copy_fails_the_install(self):
        """make install_doc: a manual that install cannot copy stops make with an error."""
        top = self.tree()
        docdir = self.configure(top, "mavis")["DOCDIR_DEST"]
        for d in ("doc/images", "doc/railroad/mavis", "mavis/doc", "bin"):
            os.makedirs(os.path.join(top, d))
        for name in ("mavis.html", "railroad/mavis/x.svg"):
            with open(os.path.join(top, "doc", name), "w") as f:
                f.write("new\n")
        # build_doc runs "xvfb-run make ...": nothing to build here
        fake = os.path.join(top, "bin", "xvfb-run")
        with open(fake, "w") as f:
            f.write("#!/bin/sh\nexit 0\n")
        os.chmod(fake, 0o755)
        root = os.path.join(top, "root")
        # install cannot replace a directory with the file
        os.makedirs(os.path.join(root + docdir, "mavis.html", "x"))
        env = dict(os.environ, PATH=os.path.join(top, "bin") + os.pathsep + os.environ["PATH"])
        p = self.make(top, "WITH_DOC=1", "DIRS=mavis", "INSTALLROOT=" + root, "install_doc", env=env)
        self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_failed_diagram_leaves_no_output(self):
        """A failed wish run of a railroad diagram: make removes its .eps and .svg, so the next make runs it again."""
        top = self.tree()
        tools = os.path.join(top, "bin")
        os.makedirs(tools)
        # wish SCRIPT TCL EPS SVG: it writes both files, then fails
        with open(os.path.join(tools, "wish"), "w") as f:
            f.write('#!/bin/sh\necho eps > "$3" && echo svg > "$4"\nexit 1\n')
        os.chmod(os.path.join(tools, "wish"), 0o755)
        tcl = min(glob.glob(os.path.join(SOURCE, "mavis", "doc", "railroad", "*.tcl")))
        name = os.path.relpath(tcl, SOURCE)
        os.makedirs(os.path.join(top, os.path.dirname(name)))
        shutil.copy2(tcl, os.path.join(top, name))
        out = os.path.join(top, "build", "doc", "railroad", "mavis", os.path.basename(tcl)[:-len(".tcl")])
        env = dict(os.environ, PATH=tools + os.pathsep + os.environ["PATH"])
        for attempt in (1, 2):
            with self.subTest(attempt=attempt):
                p = self.make(top, "-C", os.path.join(top, "mavis", "doc"), "-f", os.path.join(top, "Makefile.doc"),
                              "PROG=mavis", out + ".svg", env=env)
                self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
                for ext in (".eps", ".svg"):
                    self.assertFalse(os.path.exists(out + ext), ext)


class MavisIncludes(BuildTree):

    BACKENDS = ("radmavis", "radmavis-mt", "ldapmavis-mt")
    FILES = ("mavis/Makefile.obj", *(f"mavis/{b}.c" for b in BACKENDS))

    def test_backends_compile_with_their_include_directories(self):
        """--with-X-include of LDAP, radcli and freeradius-client gets to the compile line of the backend."""
        for radius in ("radcli", "freeradius-client"):
            with self.subTest(radius=radius):
                top = self.tree()
                self.configure(top, f"--with-{radius}-include=/opt/tactest-radius/include",
                                   "--with-ldap-include=/opt/tactest-ldap/include", "mavis")
                (inc,) = (f for f in glob.glob(os.path.join(top, "build", "Makefile.inc.*")) if not f.endswith(".bak"))
                od = os.path.join(top, "build", os.path.basename(inc).removeprefix("Makefile.inc."), "mavis")
                os.makedirs(od)
                # a prerequisite of the %.o rule, which mavis/GNUmakefile makes
                open(os.path.join(od, "token.h"), "w").close()
                objects = [b + ".o" for b in self.BACKENDS]
                p = subprocess.run([MAKE, "-r", "-n", "-f", os.path.join(top, "mavis", "Makefile.obj"), "-C", od,
                                    "BASE=" + top, *objects], capture_output=True, text=True, timeout=300, check=False)
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                lines = {o: [line for line in p.stdout.splitlines() if f"-o {o} " in line] for o in objects}
                for o, include in (("radmavis.o", "radius"), ("radmavis-mt.o", "radius"),
                                   ("ldapmavis-mt.o", "ldap")):
                    self.assertEqual(len(lines[o]), 1, p.stdout)
                    self.assertIn(f"-I/opt/tactest-{include}/include", shlex.split(lines[o][0]), lines[o][0])


class Programs(BuildTree):
    """Single targets of the programs, in a copy of the source tree."""

    def tree(self):
        top = tempfile.mkdtemp(prefix="tactest-build-")
        self.addCleanup(shutil.rmtree, top)
        shutil.copytree(SOURCE, top, dirs_exist_ok=True, symlinks=True,
                        ignore=shutil.ignore_patterns(".git", "build", "__pycache__"))
        return top

    def make(self, top, d, *args, env=None):
        """make of the given targets of directory d, after the files that GNUmakefile and mavis/GNUmakefile make."""
        (inc,) = (f for f in glob.glob(os.path.join(top, "build", "Makefile.inc.*")) if not f.endswith(".bak"))
        build = os.path.join(top, "build", os.path.basename(inc).removeprefix("Makefile.inc."))
        for target, cwd in (("misc/version.h", top), (os.path.join(build, "mavis", "token.h"), os.path.join(top, "mavis"))):
            p = subprocess.run([MAKE, "-r", target], cwd=cwd, capture_output=True, text=True, timeout=300, env=env,
                               check=False)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        os.makedirs(os.path.join(build, d), exist_ok=True)
        p = subprocess.run([MAKE, "-r", "-f", os.path.join(top, d, "Makefile.obj"), "-C", os.path.join(build, d),
                            "BASE=" + top, *args], capture_output=True, text=True, timeout=300, env=env, check=False)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return build, p.stdout

    def test_cflags_on_the_command_line(self):
        """make CFLAGS=... CPPFLAGS=...: the compile lines keep the build directories and the configure options."""
        top = self.tree()
        self.configure(top, "--with-pcre2-include=/opt/tactest-pcre2/include", "mavis", "tac_plus-ng")
        for d, o in (("mavis", "libmavis.o"), ("tac_plus-ng", "main.o")):
            with self.subTest(object=o):
                build, out = self.make(top, d, "-n", "CFLAGS=-O1 -g", "CPPFLAGS=-DTACTEST_CPPFLAGS", o)
                (words,) = (shlex.split(line) for line in out.splitlines() if f" -o {o} " in line)
                for w in ("-O1", "-g", "-DTACTEST_CPPFLAGS", f"-I{build}", "-DWITH_PCRE2", "-I/opt/tactest-pcre2/include"):
                    self.assertIn(w, words, " ".join(words))

    def test_libcrypto_of_with_ssl(self):
        """--with-ssl=DIR without --with-crypto: tac_plus (libcrypto, no libssl) links libcrypto from DIR/lib."""
        top = self.tree()
        self.configure(top, "--with-ssl=/opt/tactest-ssl", "tac_plus")
        out = self.make(top, "tac_plus", "-n", "tac_plus")[1]
        (words,) = (shlex.split(line) for line in out.splitlines() if " -o tac_plus " in line)
        self.assertIn("-L/opt/tactest-ssl/lib", words)

    @unittest.skipUnless(CC and shutil.which("readelf") and sys.platform.startswith("linux"), "no readelf or no Linux")
    def test_programs_find_libmavis_next_to_them(self):
        """The rpath of the programs starts with a literal $ORIGIN, not with an empty shell variable."""
        top = self.tree()
        self.configure(top, "--prefix=/opt/tactest-origin", "--without-doc", "mavis")
        build = self.make(top, "mavis", "mavistest")[0]
        p = subprocess.run(["readelf", "-d", os.path.join(build, "mavis", "mavistest")], capture_output=True,
                           text=True, timeout=60, check=True)
        (runpath,) = (line for line in p.stdout.splitlines() if "(RUNPATH)" in line or "(RPATH)" in line)
        self.assertRegex(runpath, r"\[\$ORIGIN/\.\./lib[^:\]]*:")

    @unittest.skipUnless(CC, "no gcc or clang")
    def test_make_uses_the_compiler_command(self):
        """--with-cc with flags: make compiles with that command."""
        top = self.tree()
        bindir = os.path.join(top, "tactest-bin")
        os.makedirs(bindir)
        log = os.path.join(top, "tactest-cc.log")
        cc = os.path.join(bindir, "tactest-cc")
        with open(cc, "w") as f:
            f.write(f'#!/bin/sh\necho "$*" >> {shlex.quote(log)}\nexec {shlex.quote(CC)} "$@"\n')
        os.chmod(cc, 0o755)
        self.configure(top, f"--with-cc={cc} -DTACTEST_CC_FLAG", "--without-doc", "mavis")
        os.remove(log)
        self.make(top, "mavis", "libmavis.o")
        with open(log) as f:
            self.assertTrue(any("-o libmavis.o" in c and "-DTACTEST_CC_FLAG" in c.split() for c in f.read().splitlines()))
