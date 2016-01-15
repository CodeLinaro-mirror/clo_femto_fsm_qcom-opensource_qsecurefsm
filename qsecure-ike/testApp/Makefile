#sources and intermediate files are separated
vpath %.c $(SRCDIR)

QSECURE_IKE_CFLAGS := $(CFLAGS)
QSECURE_IKE_CFLAGS += $(QCT_CFLAGS)

CPPFLAGS   += -I$(SRCDIR)/../include
QSECURE_IKE_CPPFLAGS := $(CPPFLAGS)
QSECURE_IKE_CPPFLAGS += $(QCT_CPPFLAGS)

QSECURE_IKE_LDLIBS := -lQsecureIkeApi -lpthread -lstdc++ -lQsecureFsmApi

LDFLAGS  += -L$(OBJDIR)/lib

APP_NAME := qsecure_ike_testApp
SRCLIST  := client_test_api.c

all: $(APP_NAME)

$(APP_NAME): $(SRCLIST)
	$(CC) $(QSECURE_IKE_CFLAGS) $(QSECURE_IKE_CPPFLAGS) $(LDFLAGS) -o $@ $^ $(QSECURE_IKE_LDLIBS)
