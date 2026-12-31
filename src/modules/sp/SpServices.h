#pragma once

#include "account/services/AccountServices.h"
#include "interfaces/backend/types.h"
#include "interfaces/types.h"
#include "modules/sp/AccountController.h"

#include <QHash>
#include <QString>
#include <optional>
#include <reckless.h>

// An SP account's service context. Its backup is encrypted to its scan key and to an xpub
// of its key: one Keys does not hold yet is asked first.
class SpServices final : public account::AccountServices<AccountController, Account> {
    Q_OBJECT

public:
    SpServices(const QString &account, AccountController *controller);

    // Made with the scan key alone, and told, when the key does not give its xpub.
    void backup(backend::RequestId token) override;

public slots:
    void onKeyXpubReady(ReqId req_id, const QString &xpub, const QString &fingerprint,
                        const QString &path);
    void onKeyError(std::optional<ReqId> req_id, const QString &message);
    void onKeyCancelled(ReqId req_id);

protected:
    // Makes the backup that waited for the answer to `req_id`.
    void backupAnswered(ReqId req_id);

private:
    // The backups waiting for the key's xpub, by the request to Keys.
    QHash<ReqId, backend::RequestId> m_waiting;
};
