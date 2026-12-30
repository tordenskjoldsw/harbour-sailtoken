# Tests of the sync that run on the host: the real Sync, Authenticator and
# core against a Nextcloud in memory. Built and run by
# tools/run-bridge-tests.sh, which passes CORE_LIB.
TEMPLATE = app
TARGET = sync-tests
QT += core gui network qml testlib
CONFIG += console c++11
CONFIG -= app_bundle

isEmpty(CORE_LIB): error("Run tools/run-bridge-tests.sh; it passes CORE_LIB.")

ROOT = $$PWD/../..
INCLUDEPATH += $$ROOT/src $$ROOT/core/include $$PWD/stubs

HEADERS += \
    $$ROOT/src/accountlistmodel.h \
    $$ROOT/src/authenticator.h \
    $$ROOT/src/autolock.h \
    $$ROOT/src/clipboardguard.h \
    $$ROOT/src/databases.h \
    $$ROOT/src/nextcloud.h \
    $$ROOT/src/sync.h \
    fakenextcloud.h

SOURCES += \
    $$ROOT/src/accountlistmodel.cpp \
    $$ROOT/src/authenticator.cpp \
    $$ROOT/src/autolock.cpp \
    $$ROOT/src/clipboardguard.cpp \
    $$ROOT/src/coretasks.cpp \
    $$ROOT/src/databasefile.cpp \
    $$ROOT/src/databases.cpp \
    $$ROOT/src/sync.cpp \
    fakenextcloud.cpp \
    nocamera.cpp \
    tst_sync.cpp

LIBS += $$CORE_LIB -lpthread -ldl -lm
