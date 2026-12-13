#include "QrExchange.h"

#include <QComboBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QPixmap>
#include <QPushButton>
#include <QStackedWidget>
#include <QThread>
#include <QVBoxLayout>

#include <Qontrol>
#include <common.h>

#include <interfaces/host.h>
#include <interfaces/widgets.h>

namespace hashcover {

namespace {

constexpr int POLL_INTERVAL_MS = 33;
constexpr int PREVIEW_SIDE = 320;
constexpr int RGB_CHANNELS = 3;

} // namespace

ScanWorker::ScanWorker() : m_scanner(bbqr_scanner_new()) {
}

void ScanWorker::scan(const QImage &image) {
    auto rgb = image.convertToFormat(QImage::Format_RGB888);
    rust::Vec<std::uint8_t> bytes;
    bytes.reserve(static_cast<std::size_t>(rgb.width()) * rgb.height() * RGB_CHANNELS);
    for (int row = 0; row < rgb.height(); ++row) {
        const auto *line = rgb.constScanLine(row);
        for (int byte = 0; byte < rgb.width() * RGB_CHANNELS; ++byte) {
            bytes.push_back(line[byte]);
        }
    }
    auto result = m_scanner->scan(rust::Slice<const std::uint8_t>(bytes.data(), bytes.size()),
                                  static_cast<std::uint32_t>(rgb.width()),
                                  static_cast<std::uint32_t>(rgb.height()));
    QByteArray payload;
    if (result.complete) {
        payload = QByteArray(reinterpret_cast<const char *>(result.payload.data()),
                             static_cast<qsizetype>(result.payload.size()));
    }
    emit scanned(static_cast<int>(result.seen), static_cast<int>(result.total), payload);
}

void ScanWorker::reset() {
    m_scanner->reset();
}

QrExchange::QrExchange(QWidget *parent, const QString &title, const QString &instructions)
    : QDialog(parent) {
    setWindowTitle(title);
    setModal(true);
    auto *host = Host::get();

    m_instructions = new QLabel(instructions);
    m_instructions->setWordWrap(true);
    m_display = host->createQrDisplay();
    auto *scanBtn = new QPushButton(TR("qr-scan-answer"));
    connect(scanBtn, &QPushButton::clicked, this, &QrExchange::onScanAnswer, qontrol::UNIQUE);
    auto *requestPage = new QWidget;
    auto *requestLayout = new QVBoxLayout(requestPage);
    requestLayout->addWidget(m_instructions);
    requestLayout->addWidget(m_display, 0, Qt::AlignHCenter);
    requestLayout->addWidget(scanBtn, 0, Qt::AlignHCenter);

    m_cameras = new QComboBox;
    connect(m_cameras, &QComboBox::activated, this, &QrExchange::onCameraPicked, qontrol::UNIQUE);
    m_preview = new QLabel;
    m_preview->setFixedSize(PREVIEW_SIDE, PREVIEW_SIDE);
    m_preview->setAlignment(Qt::AlignCenter);
    m_progress = host->createScanProgress();
    auto *backBtn = new QPushButton(TR("qr-show-request"));
    connect(backBtn, &QPushButton::clicked, this, &QrExchange::onShowRequest, qontrol::UNIQUE);
    auto *scanPage = new QWidget;
    auto *scanLayout = new QVBoxLayout(scanPage);
    scanLayout->addWidget(m_cameras);
    scanLayout->addWidget(m_preview, 0, Qt::AlignHCenter);
    scanLayout->addWidget(m_progress);
    scanLayout->addWidget(backBtn, 0, Qt::AlignHCenter);

    m_pages = new QStackedWidget;
    m_pages->addWidget(requestPage);
    m_pages->addWidget(scanPage);

    m_status = new QLabel;
    m_status->setWordWrap(true);
    m_skip = new QPushButton(TR("qr-skip-signer"));
    m_skip->setVisible(false);
    connect(m_skip, &QPushButton::clicked, this, &QrExchange::onSkip, qontrol::UNIQUE);
    auto *cancelBtn = new QPushButton(TR("cancel"));
    connect(cancelBtn, &QPushButton::clicked, this, &QDialog::reject, qontrol::UNIQUE);
    auto *buttons = new QHBoxLayout;
    buttons->addStretch();
    buttons->addWidget(m_skip);
    buttons->addWidget(cancelBtn);

    auto *layout = new QVBoxLayout(this);
    layout->addWidget(m_pages);
    layout->addWidget(m_status);
    layout->addLayout(buttons);

    m_poll.setInterval(POLL_INTERVAL_MS);
    connect(&m_poll, &QTimer::timeout, this, &QrExchange::onPollTick, qontrol::UNIQUE);
    connect(this, &QrExchange::cameraOpened, this, &QrExchange::onCameraOpened,
            static_cast<Qt::ConnectionType>(qontrol::UNIQUE | Qt::QueuedConnection));

    m_thread = new QThread(this);
    m_worker = new ScanWorker;
    m_worker->moveToThread(m_thread);
    connect(this, &QrExchange::scanRequested, m_worker, &ScanWorker::scan, qontrol::UNIQUE);
    connect(this, &QrExchange::resetRequested, m_worker, &ScanWorker::reset, qontrol::UNIQUE);
    connect(m_worker, &ScanWorker::scanned, this, &QrExchange::onScanned, qontrol::UNIQUE);
    m_thread->start();
}

QrExchange::~QrExchange() {
    stopCamera();
    m_thread->quit();
    m_thread->wait();
    delete m_worker;
}

void QrExchange::setInstructions(const QString &instructions) {
    m_instructions->setText(instructions);
}

void QrExchange::showRequest(const QByteArray &payload) {
    stopCamera();
    m_display->setPayload(payload);
    m_status->clear();
    m_pages->setCurrentIndex(0);
    emit resetRequested();
}

void QrExchange::setSkippable(bool skippable) {
    m_skip->setVisible(skippable);
}

void QrExchange::showError(const QString &error) {
    m_status->setText(error);
    emit resetRequested();
}

void QrExchange::finish() {
    stopCamera();
    m_display->stop();
    accept();
}

void QrExchange::onScanAnswer() {
    m_display->stop();
    m_pages->setCurrentIndex(1);
    m_progress->setProgress(0, 0);
    startCamera();
}

void QrExchange::onShowRequest() {
    stopCamera();
    m_pages->setCurrentIndex(0);
}

void QrExchange::onCameraPicked(int index) {
    openCamera(index);
}

void QrExchange::startCamera() {
    m_cameras->clear();
    m_camera_ids.clear();
    auto list = camera_list();
    if (!list.is_ok || list.names.empty()) {
        m_status->setText(list.is_ok ? TR("qr-no-camera")
                                     : TR("qr-camera-failed").arg(toQString(list.error)));
        return;
    }
    for (std::size_t i = 0; i < list.names.size(); ++i) {
        m_cameras->addItem(toQString(list.names[i]));
        m_camera_ids.append(std::string(list.ids[i]));
    }
    openCamera(0);
}

void QrExchange::openCamera(int index) {
    if (index < 0 || index >= m_camera_ids.size()) {
        return;
    }
    stopCamera();
    m_status->setText(TR("qr-camera-starting"));
    auto attempt = m_attempt;
    auto id = m_camera_ids.at(index);
    auto *thread = QThread::create(
        [this, attempt, id]() { emit cameraOpened(attempt, camera_open(id).into_raw()); });
    connect(thread, &QThread::finished, thread, &QThread::deleteLater, qontrol::UNIQUE);
    thread->start();
}

void QrExchange::stopCamera() {
    ++m_attempt;
    m_poll.stop();
    m_camera.reset();
}

void QrExchange::onCameraOpened(quint64 attempt, CameraHandle *handle) {
    auto camera = rust::Box<CameraHandle>::from_raw(handle);
    if (attempt != m_attempt) {
        return;
    }
    if (!camera->is_ok()) {
        m_status->setText(TR("qr-camera-failed").arg(toQString(camera->get_error())));
        return;
    }
    m_status->clear();
    m_camera = std::move(camera);
    m_last_seq = 0;
    m_poll.start();
}

void QrExchange::onPollTick() {
    if (!m_camera.has_value()) {
        return;
    }
    if (auto failure = toQString((*m_camera)->failure()); !failure.isEmpty()) {
        stopCamera();
        m_status->setText(TR("qr-camera-failed").arg(failure));
        return;
    }
    auto captured = (*m_camera)->frame();
    if (!captured.is_ok || captured.seq == m_last_seq) {
        return;
    }
    m_last_seq = captured.seq;
    auto width = static_cast<int>(captured.width);
    auto image = QImage(captured.data.data(), width, static_cast<int>(captured.height),
                        width * RGB_CHANNELS, QImage::Format_RGB888)
                     .copy();
    m_preview->setPixmap(QPixmap::fromImage(image).scaled(m_preview->size(), Qt::KeepAspectRatio,
                                                          Qt::SmoothTransformation));
    if (!m_busy) {
        m_busy = true;
        emit scanRequested(image);
    }
}

void QrExchange::onScanned(int seen, int total, const QByteArray &payload) {
    m_busy = false;
    m_progress->setProgress(seen, total);
    if (!payload.isEmpty()) {
        m_status->clear();
        emit answered(payload);
    }
}

void QrExchange::onSkip() {
    stopCamera();
    emit skipped();
}

} // namespace hashcover
