APPNAME := qsecure_ike_testApp

DIRS := .

CINCLUDE += -I$(SRCDIR)/../include

LIBS += -lQsecureIkeApi -lpthread -lstdc++ -lQsecureFsmApi

LIBDIRS  += -L$(OBJDIR_ROOT)/lib

INSTALLDIR := $(TESTINSTALL)

include $(MAKESDIR)/make.linux.apps

# TODO: Remove this override and fix code!
CONLYFLAGS += -Wno-error=missing-prototypes
