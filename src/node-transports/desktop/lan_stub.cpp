#include "lan/tanit_lan.hpp"

#include <nlohmann/json.hpp>

namespace media_cli::lan {

namespace {
const char* k_unsupported = "LAN discovery and pairing are implemented on Windows only";
} // namespace

struct LanServiceImpl {};

Service::Service() : impl_(new LanServiceImpl) {}
Service::~Service() { delete impl_; }

bool Service::prepare(const std::string&, std::string& err)
{
    err = k_unsupported;
    return false;
}
bool Service::listen(const std::string&, int, int, std::string& err)
{
    err = k_unsupported;
    return false;
}
void Service::set_advertisement(const std::string&, const std::string&, bool) {}
int Service::last_bound_port(const std::string&) const { return 0; }
void Service::stop() {}

PublicInfo Service::info() const { return {}; }
bool Service::hop_matches(const std::string&) const { return false; }
bool Service::proxy_peer(const std::string&) const { return false; }

bool Service::open_pairing(const std::vector<std::string>&, int, PairingTicket&, std::string& err,
                           const std::string&)
{
    err = k_unsupported;
    return false;
}
bool Service::open_guest_pairing(int, PairingTicket&, std::string& err, const std::string&)
{
    err = k_unsupported;
    return false;
}
std::string Service::reveal_qr(const PairingTicket&, bool) { return {}; }

PairError Service::complete_pairing(const std::string&, const std::string&, const std::string&,
                                    const std::vector<std::string>&, const std::string&,
                                    const std::string&, const std::string&, PairGrant&,
                                    std::string& err)
{
    err = k_unsupported;
    return PairError::Rejected;
}

bool Service::authorize(const std::string&, DeviceAuth&) { return false; }
bool Service::grant_current(const std::string&, const std::string&, int) { return false; }
bool Service::vfs_mount_ok(const std::string&, std::string_view) { return false; }
bool Service::authorize(const std::string&, DeviceAuth&, std::string_view, std::string_view,
                        std::string_view)
{
    return false;
}

bool read_installation_identity(const std::filesystem::path&, std::string& id, std::string& fingerprint,
                                std::string& created, std::string& err)
{
    id.clear();
    fingerprint.clear();
    created.clear();
    err = k_unsupported;
    return false;
}
std::vector<DeviceInfo> Service::devices() { return {}; }
bool Service::revoke(const std::string&, std::string& err)
{
    err = k_unsupported;
    return false;
}

bool list_paired_devices(std::string&, std::string& err)
{
    err = k_unsupported;
    return false;
}
bool list_paired_device_infos(std::vector<DeviceInfo>&, std::string& err)
{
    err = k_unsupported;
    return false;
}
bool list_lan_networks(std::vector<LanNetwork>&, std::string& err)
{
    err = k_unsupported;
    return false;
}
bool set_paired_device_networks(const std::string&, const std::vector<std::string>&, std::string& err)
{
    err = k_unsupported;
    return false;
}
bool set_paired_device_share_preset(const std::string&, const std::string&, std::string& err)
{
    err = k_unsupported;
    return false;
}
std::string lan_share_presets_json()
{
    return "{\"ok\":false,\"presets\":[]}";
}
bool revoke_paired_device(const std::string&, std::string& err)
{
    err = k_unsupported;
    return false;
}
bool forget_paired_device(const std::string&, std::string& err)
{
    err = k_unsupported;
    return false;
}
bool repair_paired_device(const std::string&, std::string& err)
{
    err = k_unsupported;
    return false;
}
bool rename_paired_device(const std::string&, const std::string&, std::string& err)
{
    err = k_unsupported;
    return false;
}
bool set_paired_device_grant(const std::string&, const std::string&, const std::string&,
                             const std::string&, const std::string&, const std::string&,
                             std::string& err, const std::vector<std::string>*)
{
    err = k_unsupported;
    return false;
}
bool list_shared_folder_mounts(std::vector<SharedFolderMount>& out, std::string&)
{
    out.clear();
    return true;
}
bool set_paired_device_search(const std::string&, const std::string&, std::string& err)
{
    err = k_unsupported;
    return false;
}
bool set_paired_device_wake(const std::string&, const std::string&, std::string& err)
{
    err = k_unsupported;
    return false;
}
bool save_paired_device_access(const std::string&, const std::string&, std::string& err)
{
    err = k_unsupported;
    return false;
}
bool discover_lan_peers(std::vector<LanSight>&, std::string& err)
{
    err = k_unsupported;
    return false;
}
bool accept_pairing_link(const std::string&, std::string& err)
{
    err = k_unsupported;
    return false;
}
bool submit_pair_edit(const std::string&, const std::string&, std::string&, std::string& err, int)
{
    err = k_unsupported;
    return false;
}
bool owner_pair_edit(const std::string&, std::string&, std::string& err)
{
    err = k_unsupported;
    return false;
}

} // namespace media_cli::lan
