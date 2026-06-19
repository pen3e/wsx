// examples/echo_server.cpp
// Minimal but production-shaped echo server built on the wsx library.
//
//   ./echo_server [port] [workers]
//
// Demonstrates: server setup, the open/message/close callbacks, graceful
// shutdown on SIGINT, and the metrics endpoint pattern (printed on exit).
#include <atomic>
#include <csignal>
#include <cstdlib>
#include <thread>

#include "wsx/core/Metrics.hpp"
#include "wsx/core/Server.hpp"
#include "wsx/utils/Logger.hpp"

namespace {
std::atomic<wsx::core::Server*> g_server{nullptr};

void onSignal(int) {
    if (auto* s = g_server.load()) s->stop();
}
}  // namespace

int main(int argc, char** argv) {
    using namespace wsx;

    utils::Logger::instance().setLevel(utils::LogLevel::Info);

    websocket::ServerConfig cfg;
    cfg.port = (argc > 1) ? static_cast<std::uint16_t>(std::atoi(argv[1])) : 8080;
    cfg.workerThreads = (argc > 2) ? static_cast<unsigned>(std::atoi(argv[2])) : 0;
    cfg.enablePermessageDeflate = true;

    core::Server server(cfg);

    server.onOpen([](websocket::Connection& c) {
        WSX_INFO("echo").msg("client connected").kv("peer", c.peer());
    });

    server.onMessage([](websocket::Connection& c, websocket::MessageType type,
                        std::span<const std::uint8_t> data) {
        // Echo the payload straight back, preserving text/binary type.
        c.sendMessage(type, data);
    });

    server.onClose([](websocket::Connection& c, std::uint16_t code, std::string_view reason) {
        WSX_INFO("echo").msg("client closed").kv("peer", c.peer())
            .kv("code", code).kv("reason", reason);
    });

    g_server.store(&server);
    std::signal(SIGINT, onSignal);
    std::signal(SIGTERM, onSignal);

    server.run();  // blocks until stop()

    std::fputs("\n--- final metrics ---\n", stderr);
    std::fputs(core::Metrics::instance().prometheus().c_str(), stderr);
    return 0;
}
