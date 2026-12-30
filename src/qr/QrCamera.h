#pragma once

#include "qr/QrTypes.h"

#include <QList>
#include <QObject>
#include <QStringList>

#include <cstdint>
#include <memory>
#include <optional>
#include <string>

#include <reckless.h>

class QTimer;

namespace qr {

// A camera handing out bare frames: lists the cameras, opens one off the GUI thread,
// and emits each new picture it captures.
class QrCamera : public QObject {
    Q_OBJECT

public:
    enum class State : std::uint8_t { Starting, None, Denied, Failed, Live };

    static constexpr int POLL_INTERVAL_MS = 33;

    explicit QrCamera(QObject *parent = nullptr);
    ~QrCamera() override;
    // Lists the cameras and opens the one picked last.
    void start();
    // `camera` indexes cameras().
    void open(int camera);
    void stop();
    [[nodiscard]] auto cameras() const -> QStringList;
    [[nodiscard]] auto camera() const -> int;
    [[nodiscard]] auto state() const -> State;

signals:
    void frame(const qr::CameraFrame &frame);
    void stateChanged(qr::QrCamera::State state);

public slots:
    void onOpened();
    void onPollTick();

protected:
    void setState(State state);

private:
    using Handle = std::optional<rust::Box<CameraHandle>>;

    Handle m_handle;
    // Where the open() made last puts its camera. Its thread holds it too: one stopped, or
    // outliving this object, releases the device as its thread is deleted.
    std::shared_ptr<Handle> m_opening;
    // The thread of that open(), nullptr when none runs.
    const QObject *m_opening_thread = nullptr;
    QTimer *m_poll_timer = nullptr;
    QStringList m_names;
    // Parallel to m_names: the id camera_open() takes.
    QList<std::string> m_ids;
    int m_camera = 0;
    quint64 m_last_seq = 0;
    State m_state = State::Starting;
};

} // namespace qr
