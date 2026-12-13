#pragma once

#include <optional>

#include <QByteArray>
#include <QDialog>
#include <QImage>
#include <QObject>
#include <QString>
#include <QTimer>

#include "Common.h"

class QComboBox;
class QLabel;
class QPushButton;
class QStackedWidget;
class QThread;
class IQrDisplayWidget;
class IScanProgressWidget;

namespace hashcover {

// Joins the BBQR parts read off camera frames, on its own thread.
class ScanWorker : public QObject {
    Q_OBJECT

public:
    ScanWorker();

signals:
    void scanned(int seen, int total, QByteArray payload);

public slots:
    void scan(const QImage &image);
    void reset();

private:
    rust::Box<BbqrScanner> m_scanner;
};

// One BIP-377 exchange with a QR signer: the request shown as animated BBQR codes
// (the host's QR display, in the user's QR settings), then the signer's answer
// scanned with a camera, the plugin's own: the host offers no camera to plugins.
// answered() hands each completed payload to the caller, which closes the dialog
// with finish() or shows why the payload is not the answer and scans on.
class QrExchange : public QDialog {
    Q_OBJECT

public:
    QrExchange(QWidget *parent, const QString &title, const QString &instructions);
    ~QrExchange() override;

    void setInstructions(const QString &instructions);
    void showRequest(const QByteArray &payload);
    // `skippable`: a Skip button answers skipped(), for a signer a spend can do without.
    void setSkippable(bool skippable);
    void showError(const QString &error);
    void finish();

signals:
    void answered(QByteArray payload);
    void skipped();
    void cameraOpened(quint64 attempt, CameraHandle *handle);
    void scanRequested(QImage image);
    void resetRequested();

public slots:
    void onScanAnswer();
    void onShowRequest();
    void onCameraPicked(int index);
    void onCameraOpened(quint64 attempt, CameraHandle *handle);
    void onPollTick();
    void onScanned(int seen, int total, const QByteArray &payload);
    void onSkip();

protected:
    void startCamera();
    void openCamera(int index);
    void stopCamera();

private:
    QStackedWidget *m_pages = nullptr;
    QLabel *m_instructions = nullptr;
    IQrDisplayWidget *m_display = nullptr;
    QComboBox *m_cameras = nullptr;
    QLabel *m_preview = nullptr;
    IScanProgressWidget *m_progress = nullptr;
    QLabel *m_status = nullptr;
    QPushButton *m_skip = nullptr;
    QTimer m_poll;
    QList<std::string> m_camera_ids;
    std::optional<rust::Box<CameraHandle>> m_camera;
    quint64 m_attempt = 0;
    quint64 m_last_seq = 0;
    QThread *m_thread = nullptr;
    ScanWorker *m_worker = nullptr;
    bool m_busy = false;
};

} // namespace hashcover
