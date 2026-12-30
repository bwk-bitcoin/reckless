#pragma once

#include "PluginLibrary.h"

#include "interfaces/module.h"
#include "interfaces/signer.h"

#include <QApplication>
#include <QMap>
#include <QObject>
#include <QPointer>
#include <QString>
#include <functional>
#include <optional>
#include <type_traits>
#include <utility>

// What keeps an exception a plugin throws from ending Reckless: every call the host makes
// into a plugin, and every event delivered to a plugin's object, catches it, and the
// plugin's row in Settings shows it. Code that belongs to no plugin is called with no
// handler, so a host bug still ends Reckless where it happens.
//
// Out of reach, whatever is caught here: a thread the plugin runs without a handler of its
// own, an exception leaving a destructor or a noexcept function, a crash, an abort.
namespace host {

// What the exception being handled says.
[[nodiscard]] auto thrownText() -> QString;
// Shows `error` as the plugin's own, `library` being PluginLibrary::owner(). Any thread.
void reportThrown(const QString &library, const QString &error);

// Runs `call`, a call into the plugin `callee` belongs to: what it threw, already reported,
// or nullopt once it returned.
template <typename Call>
[[nodiscard]] auto attempt(const QObject *callee, Call call) -> std::optional<QString> {
    auto library = PluginLibrary::owner(callee);
    if (library.isEmpty()) {
        call();
        return std::nullopt;
    }
    try {
        call();
    } catch (...) {
        auto error = thrownText();
        reportThrown(library, error);
        return error;
    }
    return std::nullopt;
}

// What stands for the answer a plugin threw instead of giving.
template <typename Result> [[nodiscard]] auto noAnswer() -> Result {
    if constexpr (std::is_same_v<Result, plugin::SignerState>) {
        return plugin::SignerState::Unsupported;
    } else {
        return Result{};
    }
}

// `call`'s answer, noAnswer() when it threw.
template <typename Call>
auto guarded(const QObject *callee, Call call) -> std::invoke_result_t<Call> {
    using Result = std::invoke_result_t<Call>;
    if constexpr (std::is_void_v<Result>) {
        (void)attempt(callee, std::move(call));
    } else {
        std::optional<Result> answer;
        (void)attempt(callee, [&answer, &call] { answer.emplace(call()); });
        return answer.has_value() ? std::move(*answer) : noAnswer<Result>();
    }
}

// guarded(), for a method of the plugin's object itself.
template <typename Target, typename Method, typename... Args>
auto ask(Target *target, Method method, Args &&...args)
    -> std::invoke_result_t<Method, Target *, Args...> {
    return guarded(target,
                   [&] { return std::invoke(method, target, std::forward<Args>(args)...); });
}

// The plugin's meta(), empty when it threw.
[[nodiscard]] auto pluginMeta(const IPlugin *plugin) -> QMap<QString, QString>;
// The plugin's wantedAccess(), nothing when it threw.
[[nodiscard]] auto pluginWantedAccess(const IPlugin *plugin) -> plugin::Access;

// Sends an account service a request. One that threw is answered with the service's
// error(), once the caller has returned, as the plugin would have refused it.
template <typename Service, typename Method, typename Request, typename... Args>
void request(Service *service, Method method, Request request_id, Args &&...args) {
    QPointer<Service> target(service);
    auto thrown = attempt(
        service, [&] { std::invoke(method, service, request_id, std::forward<Args>(args)...); });
    if (thrown.has_value() && target != nullptr) {
        QMetaObject::invokeMethod(
            service,
            [service, request_id, error = *thrown] { emit service->error(request_id, error); },
            Qt::QueuedConnection);
    }
}

// An id no signer allocates, for a request it threw on.
[[nodiscard]] auto refusedRequest() -> ReqId;

// Sends a signer a request, with request()'s handling of one that threw.
template <typename Method, typename... Args>
[[nodiscard]] auto signerRequest(ISigner *signer, Method method, Args &&...args) -> ReqId {
    QPointer<ISigner> target(signer);
    ReqId reqId = 0;
    auto thrown =
        attempt(signer, [&] { reqId = std::invoke(method, signer, std::forward<Args>(args)...); });
    if (!thrown.has_value() || target == nullptr) {
        return reqId;
    }
    reqId = refusedRequest();
    QMetaObject::invokeMethod(
        signer, [signer, reqId, error = *thrown] { emit signer->error(reqId, error); },
        Qt::QueuedConnection);
    return reqId;
}

// Reckless's application: an exception leaving a plugin object's own event (a click in its
// widget, its timer, a queued call, in the GUI thread or a thread's event loop) stops there.
class Application final : public QApplication {
public:
    using QApplication::QApplication;

    auto notify(QObject *receiver, QEvent *event) -> bool override;

private:
    // noexcept: a host exception ends Reckless here, before a plugin's handler further up
    // the stack takes it for the plugin's.
    auto notifyHost(QObject *receiver, QEvent *event) noexcept -> bool;
};

} // namespace host
