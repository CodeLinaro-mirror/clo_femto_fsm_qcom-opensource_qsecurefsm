OBJDIR_ROOT=$(OBJDIR)
SRCDIR_ROOT=$(SRCDIR)
LIBDIR=$(OBJDIR_ROOT)/lib
BINDIR=$(OBJDIR_ROOT)/bin

SUBDIRS := qsecure-api qsecure-ike

ifdef BUILD_TEST
SUBDIRS += qsecure-ike/testApp

qsecure-ike/testApp: qsecure-api qsecure-ike

endif

include $(MAKESDIR)/make.subdirs
