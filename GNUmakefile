#
# This makefile requires GNU make.
#

TR	= /usr/bin/tr

ifneq ($(wildcard /usr/xpg4/bin/tr),)
	TR	= /usr/xpg4/bin/tr
endif

OSs	:= $(shell uname -s | env -i $(TR) "[:upper:]/ " "[:lower:]--")
OSr	:= $(shell uname -r | sed "s/(.*)//" | env -i $(TR) "[:upper:]/ " "[:lower:]--")
OSm	:= $(shell uname -m | env -i $(TR) "[:upper:]/ " "[:lower:]--")
OS	:= $(OSs)-$(OSr)-$(OSm)
GITBRANCH := $(shell sh $(CURDIR)/misc/gitbranch.sh $(CURDIR))
GITBRANCH_EXT :=

ifneq ($(GITBRANCH),)
  GITBRANCH_EXT := -$(GITBRANCH)
endif

all: misc/version.h dirs install_fakeroot_doc

misc/version.h: LAST_COMMIT
	@set `cat $<` && printf "#define VERSION \"$$1\"\n#define RELEASE \"$$2\"\n" > $@

build:
	mkdir -p -m 0755 $@

ifneq ($(wildcard build/Makefile.inc.$(OS)$(GITBRANCH_EXT)),)
include Makefile.inc

install_fakeroot_doc:
	@$(MAKE) -r BASE=$(BASE) INSTALLROOT=$(BASE)/build/$(OS)$(GITBRANCH_EXT)/fakeroot install_doc

dirs: misc/version.h
	@for D in $(DIRS) ; do $(MAKE) -r -C $$D BASE=$(BASE) || [ ! -d $$D ] || exit 1; done

install: misc/version.h install_doc
	@for D in $(DIRS) ; do [ ! -d $$D ] || $(MAKE) -r -C $$D BASE=$(BASE) install || exit 1; done

$(INSTALLROOT)$(DOCDIR_DEST)/railroad: $(BASE)/doc/railroad build_doc
	@mkdir -p -m 0755 $@; for D in $(DIRS) ; do [ ! -d $</$$D ] || { mkdir -p -m 0755 $@/$$D && $(INSTALL) -m 0644 $</$$D/* $@/$$D ; } || exit 1; done

build_doc: $(BASE)/doc/images
	for D in $(DIRS) ; do [ ! -d $$D/doc ] || xvfb-run $(MAKE) -r -C $$D/doc -f $(BASE)/Makefile.doc PROG=$$D BASE=$(BASE) || exit 1; done

$(INSTALLROOT)$(DOCDIR_DEST): $(BASE)/doc build_doc $(INSTALLROOT)$(DOCDIR_DEST)/railroad
	@if [ -f $</mavis.html ]; then mkdir -p -m 0755 $@ && $(INSTALL) -m 0644 $</*.* $@ ; fi

ifeq ($(WITH_DOC),1)
install_doc: build_doc $(INSTALLROOT)$(DOCDIR_DEST) $(INSTALLROOT)$(DOCDIR_DEST)/railroad
else
install_doc:
endif

else

build/Makefile.inc.$(OS)$(GITBRANCH_EXT): build configure
	./configure

dirs: build/Makefile.inc.$(OS)$(GITBRANCH_EXT)
	@$(MAKE) -r $@

install: dirs
	@$(MAKE) -r $@

install_fakeroot_doc: dirs
	@$(MAKE) -r $@

endif

print-builddir:
	@echo build/$(OS)$(GITBRANCH_EXT)

clean:
	@-rm -rf build/$(OS)$(GITBRANCH_EXT) spawnd/perl/Makefile

distclean: clean
	@rm -rf *~ */*~ */*/*~ build ; mkdir -m 0755 build

tidy:
	@-rm -rf build spawnd/perl/Makefile *~ */*~ */*/*~
 


