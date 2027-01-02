// The sync through the real Authenticator and core against a Nextcloud in memory:
// no change made here or on another device may get lost.
#include <QFile>
#include <QGuiApplication>
#include <QScopedPointer>
#include <QSettings>
#include <QSignalSpy>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QtTest>

#include "accountlistmodel.h"
#include "authenticator.h"
#include "databases.h"
#include "fakenextcloud.h"
#include "sync.h"

namespace {

const int TimeoutMs = 30000;
const QString Password = QStringLiteral("made-up master password");

QByteArray readFile(const QString &path)
{
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray();
}

bool writeFile(const QString &path, const QByteArray &data)
{
    QFile file(path);
    return file.open(QIODevice::WriteOnly) && file.write(data) == data.size();
}

void useHome(const QString &path)
{
    qputenv("XDG_DATA_HOME", QFile::encodeName(path + QStringLiteral("/data")));
    qputenv("XDG_CONFIG_HOME", QFile::encodeName(path + QStringLiteral("/config")));
}

bool addAccount(Authenticator &authenticator, const QString &issuer)
{
    return authenticator.preparePending(QStringLiteral("GEZDGNBVGY3TQOJQ"), 0, 6, 30, false)
            == Authenticator::PendingReady
        && authenticator.addPending(issuer, QStringLiteral("user"));
}

QString settingsPath()
{
    return QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation)
        + QStringLiteral("/settings.ini");
}

} // namespace

class SyncTest : public QObject
{
    Q_OBJECT

private slots:
    void init();
    void cleanup();
    void mergesChangesOfBothSides();
    void savesAnEarlierMergeBeforeItCountsAsSynced();
    void uploadsAnEditWhoseSaveFailed_data();
    void uploadsAnEditWhoseSaveFailed();
    void mergesAnOlderCopyAddedLater_data();
    void mergesAnOlderCopyAddedLater();
    void aDownloadWaitsForAFileMerge_data();
    void aDownloadWaitsForAFileMerge();
    void aNewPathKeepsAConfirmation();
    void aNewPathConfirmsNothing();
    void aNewCertificateConfirmsNothing_data();
    void aNewCertificateConfirmsNothing();
    void namesAKeyFileThatIsTooLarge_data();
    void namesAKeyFileThatIsTooLarge();

private:
    // Another device: opens file and returns the issuers of its entries;
    // with an issuer, adds an account first and stores the result in edited.
    QStringList openElsewhere(const QByteArray &file, const QString &issuer = QString(),
                              QByteArray *edited = nullptr);
    QByteArray withAccount(const QByteArray &file, const QString &issuer);
    QByteArray localFile() const;
    void add(const QString &issuer);
    void waitUntilSynced();
    void makeDevice();
    // As if the sync settings had come with a file.
    void forgetSync();
    // A file in place of the backup directory keeps saves from working.
    void breakSaves();
    void repairSaves();

    QScopedPointer<QTemporaryDir> m_directory;
    QScopedPointer<Authenticator> m_authenticator;
    QScopedPointer<Sync> m_sync;
    int m_devices = 0;
};

void SyncTest::init()
{
    fakeNextcloud = FakeNextcloud();
    m_directory.reset(new QTemporaryDir);
    QVERIFY(m_directory->isValid());
    useHome(m_directory->filePath(QStringLiteral("phone")));
    makeDevice();
    m_authenticator->createFile(Password, Authenticator::KdfStandard);
    QTRY_COMPARE_WITH_TIMEOUT(m_authenticator->state(), Authenticator::Unlocked, TimeoutMs);
    m_sync->setUpManually(QStringLiteral("https://cloud.example"), QStringLiteral("/Test.kdbx"),
                          QStringLiteral("user"), QStringLiteral("app password"));
    QTRY_COMPARE_WITH_TIMEOUT(m_sync->setupState(), Sync::SetupDone, TimeoutMs);
    waitUntilSynced();
    QCOMPARE(fakeNextcloud.uploads.size(), 1);
}

void SyncTest::makeDevice()
{
    m_sync.reset();
    m_authenticator.reset(new Authenticator);
    m_sync.reset(new Sync(m_authenticator.data()));
}

void SyncTest::forgetSync()
{
    QSettings settings(settingsPath(), QSettings::IniFormat);
    settings.remove(QStringLiteral("sync"));
}

void SyncTest::cleanup()
{
    m_sync.reset();
    m_authenticator.reset();
    m_directory.reset();
}

QStringList SyncTest::openElsewhere(const QByteArray &file, const QString &issuer,
                                    QByteArray *edited)
{
    const QString home = m_directory->filePath(QStringLiteral("device-%1").arg(++m_devices));
    const QString path = home + QStringLiteral(".kdbx");
    QStringList issuers;
    useHome(home);
    {
        Authenticator other;
        if (!writeFile(path, file))
            return issuers;
        other.setSourcePath(path);
        other.addFile(Password, Authenticator::KdfStandard);
        QTest::qWaitFor([&other] { return other.state() == Authenticator::Unlocked; }, TimeoutMs);
        if (!issuer.isEmpty()) {
            addAccount(other, issuer);
            QTest::qWaitFor([&other] { return !other.busy(); }, TimeoutMs);
        }
        if (edited)
            *edited = readFile(Databases::databasePath(Databases::DefaultName));
        AccountListModel accounts;
        accounts.setSource(&other);
        accounts.componentComplete();
        for (int row = 0; row < accounts.rowCount(); ++row)
            issuers.append(accounts.data(accounts.index(row), AccountListModel::IssuerRole)
                               .toString());
    }
    useHome(m_directory->filePath(QStringLiteral("phone")));
    return issuers;
}

QByteArray SyncTest::withAccount(const QByteArray &file, const QString &issuer)
{
    QByteArray edited;
    openElsewhere(file, issuer, &edited);
    return edited;
}

QByteArray SyncTest::localFile() const
{
    return readFile(Databases::databasePath(Databases::DefaultName));
}

void SyncTest::add(const QString &issuer)
{
    QVERIFY(addAccount(*m_authenticator, issuer));
    QTRY_VERIFY_WITH_TIMEOUT(!m_authenticator->busy(), TimeoutMs);
}

void SyncTest::waitUntilSynced()
{
    QTRY_COMPARE_WITH_TIMEOUT(m_sync->state(), Sync::Idle, TimeoutMs);
}

void SyncTest::mergesChangesOfBothSides()
{
    fakeNextcloud.store(withAccount(fakeNextcloud.file, QStringLiteral("Computer")));
    add(QStringLiteral("Phone"));
    waitUntilSynced();

    const QStringList issuers = openElsewhere(fakeNextcloud.file);
    QVERIFY(issuers.contains(QStringLiteral("Computer")));
    QVERIFY(issuers.contains(QStringLiteral("Phone")));
    QCOMPARE(fakeNextcloud.file, localFile());
}

void SyncTest::breakSaves()
{
    const QString backups = Databases::backupDirectory();
    QVERIFY(QFile::rename(backups, backups + QStringLiteral("-moved")));
    QVERIFY(writeFile(backups, "x"));
}

void SyncTest::repairSaves()
{
    const QString backups = Databases::backupDirectory();
    QVERIFY(QFile::remove(backups));
    QVERIFY(QFile::rename(backups + QStringLiteral("-moved"), backups));
}

void SyncTest::savesAnEarlierMergeBeforeItCountsAsSynced()
{
    fakeNextcloud.store(withAccount(fakeNextcloud.file, QStringLiteral("Computer")));
    const QByteArray computerFile = fakeNextcloud.file;
    breakSaves();
    m_sync->sync();
    QTRY_COMPARE_WITH_TIMEOUT(m_sync->state(), Sync::Failed, TimeoutMs);
    // The merge is in memory now, so this one brings nothing new.
    m_sync->sync();
    QCOMPARE(m_sync->state(), Sync::Syncing);
    QTRY_VERIFY_WITH_TIMEOUT(m_sync->state() != Sync::Syncing, TimeoutMs);
    QCOMPARE(m_sync->state(), Sync::Failed);
    QCOMPARE(fakeNextcloud.file, computerFile);

    // What was only in memory is gone; the server still has it.
    repairSaves();
    m_authenticator->lock();
    QCOMPARE(m_authenticator->error(), Authenticator::ChangesDiscarded);
    m_authenticator->unlock(Password);
    QTRY_COMPARE_WITH_TIMEOUT(m_authenticator->state(), Authenticator::Unlocked, TimeoutMs);
    waitUntilSynced();
    add(QStringLiteral("Phone"));
    waitUntilSynced();
    const QStringList issuers = openElsewhere(fakeNextcloud.file);
    QVERIFY(issuers.contains(QStringLiteral("Computer")));
    QVERIFY(issuers.contains(QStringLiteral("Phone")));
}

void SyncTest::uploadsAnEditWhoseSaveFailed_data()
{
    QTest::addColumn<bool>("onServer");
    QTest::addColumn<bool>("changedOnServer");
    QTest::newRow("changed on the server") << true << true;
    QTest::newRow("unchanged on the server") << true << false;
    QTest::newRow("missing on the server") << false << false;
}

void SyncTest::uploadsAnEditWhoseSaveFailed()
{
    QFETCH(bool, onServer);
    QFETCH(bool, changedOnServer);
    if (changedOnServer)
        fakeNextcloud.store(withAccount(fakeNextcloud.file, QStringLiteral("Computer")));
    if (!onServer)
        fakeNextcloud.file.clear();
    breakSaves();
    add(QStringLiteral("Phone"));
    QVERIFY(m_authenticator->dirty());
    repairSaves();
    m_sync->sync();
    waitUntilSynced();

    QVERIFY(!m_authenticator->dirty());
    const QStringList issuers = openElsewhere(fakeNextcloud.file);
    QCOMPARE(issuers.contains(QStringLiteral("Computer")), changedOnServer);
    QVERIFY(issuers.contains(QStringLiteral("Phone")));
}




void SyncTest::mergesAnOlderCopyAddedLater_data()
{
    QTest::addColumn<bool>("inTheApp");
    QTest::newRow("file deleted in the app") << true;
    QTest::newRow("file gone at the start") << false;
}

void SyncTest::mergesAnOlderCopyAddedLater()
{
    QFETCH(bool, inTheApp);
    const QString copy = m_directory->filePath(QStringLiteral("older.kdbx"));
    QVERIFY(writeFile(copy, localFile()));
    add(QStringLiteral("Newer"));
    waitUntilSynced();
    if (inTheApp) {
        QVERIFY(m_authenticator->removeFile());
    } else {
        QVERIFY(QFile::remove(Databases::databasePath(Databases::DefaultName)));
        makeDevice();
    }

    m_authenticator->setSourcePath(copy);
    m_authenticator->addFile(Password, Authenticator::KdfStandard);
    QTRY_COMPARE_WITH_TIMEOUT(m_authenticator->state(), Authenticator::Unlocked, TimeoutMs);
    // The configuration came with the file and needs a confirmation again.
    QTRY_COMPARE_WITH_TIMEOUT(m_sync->problem(), Sync::Unconfirmed, TimeoutMs);
    m_sync->confirmConfiguration();
    waitUntilSynced();
    QVERIFY(openElsewhere(fakeNextcloud.file).contains(QStringLiteral("Newer")));
    QVERIFY(openElsewhere(localFile()).contains(QStringLiteral("Newer")));
}

void SyncTest::namesAKeyFileThatIsTooLarge_data()
{
    QTest::addColumn<int>("excess");
    QTest::addColumn<int>("error");
    // Read and hashed, but this file was never protected with it.
    QTest::newRow("as large as allowed") << 0 << int(Authenticator::WrongPassword);
    QTest::newRow("one byte more") << 1 << int(Authenticator::KeyFileTooLarge);
}

void SyncTest::namesAKeyFileThatIsTooLarge()
{
    QFETCH(int, excess);
    QFETCH(int, error);
    const QString copy = m_directory->filePath(QStringLiteral("copy.kdbx"));
    const QString keyFile = m_directory->filePath(QStringLiteral("photo.jpg"));
    QVERIFY(writeFile(copy, localFile()));
    QVERIFY(writeFile(keyFile, QByteArray(m_authenticator->maxKeyFileMegabytes() * 1024 * 1024 + excess, 'p')));
    QVERIFY(m_authenticator->removeFile());

    m_authenticator->setSourcePath(copy);
    m_authenticator->setSourceKeyFilePath(keyFile);
    m_authenticator->addFile(Password, Authenticator::KdfStandard);
    QTRY_COMPARE_WITH_TIMEOUT(int(m_authenticator->error()), error, TimeoutMs);
    QVERIFY(m_authenticator->state() != Authenticator::Unlocked);
}

void SyncTest::aDownloadWaitsForAFileMerge_data()
{
    QTest::addColumn<bool>("fileChanges");
    QTest::newRow("the file brings changes") << true;
    QTest::newRow("the file brings nothing") << false;
}

void SyncTest::aDownloadWaitsForAFileMerge()
{
    QFETCH(bool, fileChanges);
    const QString path = m_directory->filePath(QStringLiteral("merge.kdbx"));
    QVERIFY(writeFile(path, fileChanges ? withAccount(localFile(), QStringLiteral("File"))
                                        : localFile()));
    fakeNextcloud.store(withAccount(fakeNextcloud.file, QStringLiteral("Computer")));
    fakeNextcloud.uploads.clear();
    fakeNextcloud.holdDownloads = true;
    m_sync->sync();
    QTRY_VERIFY_WITH_TIMEOUT(fakeNextcloud.heldDownload, TimeoutMs);
    add(QStringLiteral("Phone"));

    QSignalSpy finished(m_authenticator.data(), &Authenticator::mergeFinished);
    m_authenticator->mergeFile(path);
    QVERIFY(m_authenticator->merging());
    fakeNextcloud.releaseDownload();
    QTRY_VERIFY_WITH_TIMEOUT(!m_authenticator->busy(), TimeoutMs);
    waitUntilSynced();

    QCOMPARE(finished.count(), 1);
    QVERIFY(!m_authenticator->dirty());
    QVERIFY(!fakeNextcloud.uploads.isEmpty());
    // No upload, not even one a later upload corrects, drops the change.
    for (const QByteArray &upload : fakeNextcloud.uploads)
        QVERIFY(openElsewhere(upload).contains(QStringLiteral("Computer")));
    const QStringList issuers = openElsewhere(fakeNextcloud.file);
    QVERIFY(issuers.contains(QStringLiteral("Phone")));
    QCOMPARE(issuers.contains(QStringLiteral("File")), fileChanges);
}


void SyncTest::aNewPathKeepsAConfirmation()
{
    m_sync->changePath(QStringLiteral("/Other.kdbx"));
    QTRY_COMPARE_WITH_TIMEOUT(fakeNextcloud.uploads.size(), 2, TimeoutMs);
    waitUntilSynced();
    QVERIFY(m_sync->storedSettingsConfirmed());
}

void SyncTest::aNewPathConfirmsNothing()
{
    forgetSync();
    fakeNextcloud.requests = 0;
    m_sync->changePath(QStringLiteral("/Other.kdbx"));
    QTRY_VERIFY_WITH_TIMEOUT(!m_authenticator->busy(), TimeoutMs);
    QTRY_VERIFY_WITH_TIMEOUT(m_sync->state() != Sync::Syncing, TimeoutMs);
    QVERIFY(!m_sync->storedSettingsConfirmed());
    QCOMPARE(m_sync->problem(), Sync::Unconfirmed);
    QVERIFY(m_sync->takeConfirmationRequest());
    QCOMPARE(fakeNextcloud.requests, 0);
    QCOMPARE(m_sync->storedPath(), QStringLiteral("/Other.kdbx"));

    m_sync->confirmConfiguration();
    waitUntilSynced();
    QVERIFY(fakeNextcloud.requests > 0);
}

void SyncTest::aNewCertificateConfirmsNothing_data()
{
    QTest::addColumn<bool>("confirmed");
    QTest::newRow("confirmed before") << true;
    QTest::newRow("not confirmed before") << false;
}

void SyncTest::aNewCertificateConfirmsNothing()
{
    QFETCH(bool, confirmed);
    fakeNextcloud.untrusted = true;
    m_sync->sync();
    QTRY_COMPARE_WITH_TIMEOUT(m_sync->state(), Sync::Failed, TimeoutMs);
    QCOMPARE(m_sync->problem(), Sync::CertificateUnknown);
    if (!confirmed)
        forgetSync();
    fakeNextcloud.untrusted = false;
    fakeNextcloud.requests = 0;
    m_sync->trustCertificate();

    QCOMPARE(m_sync->storedSettingsConfirmed(), confirmed);
    QTRY_VERIFY_WITH_TIMEOUT(!m_authenticator->busy(), TimeoutMs);
    QTRY_VERIFY_WITH_TIMEOUT(m_sync->state() != Sync::Syncing, TimeoutMs);
    QCOMPARE(m_sync->state(), confirmed ? Sync::Idle : Sync::Failed);
    QCOMPARE(fakeNextcloud.requests > 0, confirmed);
}

int main(int argc, char *argv[])
{
    qputenv("QT_QPA_PLATFORM", "offscreen");
    QGuiApplication app(argc, argv);
    QCoreApplication::setOrganizationName(QStringLiteral("de.tordenskjold"));
    QCoreApplication::setApplicationName(QStringLiteral("sailtoken-tests"));
    SyncTest test;
    return QTest::qExec(&test, argc, argv);
}

#include "tst_sync.moc"
