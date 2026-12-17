#!/bin/bash
set -eo pipefail

echo "🛠️ Disable required actions not used by 𝝵-Guard"

# Users of the zeta-guard realm authenticate via SMC-B or SekIDP only. A required action that stays enabled can be
# triggered by any client via kc_action (application initiated action), e.g. UPDATE_PASSWORD would give a SekIDP
# identity a local password.

REALM="zeta-guard"

for ACTION in \
  CONFIGURE_TOTP \
  TERMS_AND_CONDITIONS \
  UPDATE_PASSWORD \
  UPDATE_PROFILE \
  VERIFY_EMAIL \
  delete_account \
  webauthn-register \
  webauthn-register-passwordless \
  VERIFY_PROFILE \
  delete_credential \
  idp_link \
  CONFIGURE_RECOVERY_AUTHN_CODES \
  update_user_locale; do
  echo "   $ACTION"
  ./kcadm.sh update "authentication/required-actions/$ACTION" -r "$REALM" -s enabled=false -s defaultAction=false
done
