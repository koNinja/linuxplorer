#ifndef LINUXPLORER_ENGINE_TOAST_SERVICE_HPP_
#define LINUXPLORER_ENGINE_TOAST_SERVICE_HPP_

#include <engine/enginefwd.hpp>
#include <thread>
#include <mutex>

#include <engine/win32/handle.hpp>
#include <engine/models/notification/notification_handler.hpp>

#include <chrono>

#include <quill/Logger.h>

namespace linuxplorer::engine::services {
	enum class toast_service_state {
		pending,
		running,
		stopped
	};

	class LINUXPLORER_ENGINE_API toast_service {
	private:
		struct notification_completion_information {
		public:
			std::weak_ptr<models::notification::notification_completion_state> m_state;
			std::chrono::steady_clock::time_point m_timestamp;
		};
		inline static constexpr std::chrono::steady_clock::duration s_timeout = std::chrono::seconds(30);

		using this_t = toast_service;
		static win32::unique_event_handle s_stop_event;
		static std::thread s_thread;
		
		static quill::Logger* s_logger;
		static std::unordered_map<std::uint64_t, notification_completion_information> s_completion_states;
		static std::atomic<toast_service_state> s_state;
		
		static void thread_main();
		static bool can_respond_stop();
		static void on_notification_requested();

		static bool try_initialize_toast_backend_this_thread();
	public:
		toast_service() = delete;
		toast_service(const toast_service&) = delete;
		toast_service(toast_service&&) = delete;
		~toast_service() = delete;
		
		static toast_service_state get_state(std::memory_order order = std::memory_order::release) noexcept;

		static void start();
		static void request_stop() noexcept;
		static void wait() noexcept;
	};
}

#endif // LINUXPLORER_ENGINE_TOAST_SERVICE_HPP_