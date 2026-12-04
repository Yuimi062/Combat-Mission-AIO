#pragma once

#ifndef AIO_LOG_H
#define AIO_LOG_H

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdint.h>
#include <time.h>
#include <string.h>

namespace aio {

enum class LogLevel : int {
    Debug = 0,
    Info  = 1,
    Warn  = 2,
    Error = 3,
    Fatal = 4
};

struct LogEntry {
    uint64_t timestamp_ms;
    LogLevel level;
    char message[512];
};

class Logger {
public:
    static constexpr size_t RING_BUFFER_SIZE = 1024;

    static Logger& Instance() {
        static Logger instance;
        return instance;
    }

    void Init(const char* log_file_name = "aio_middleware.log") {
        EnterCriticalSection(&m_cs);
        if (!m_initialized) {
            strncpy_s(m_file_path, log_file_name, sizeof(m_file_path) - 1);
            m_file = fopen(m_file_path, "a+");
            if (m_file) {
                fprintf(m_file, "\n================================================================================\n");
                fprintf(m_file, "[AIO] Logger initialized at %llu ms\n", (unsigned long long)GetTickCount64());
                fprintf(m_file, "================================================================================\n");
                fflush(m_file);
            }
            m_initialized = true;
        }
        LeaveCriticalSection(&m_cs);
    }

    void Shutdown() {
        EnterCriticalSection(&m_cs);
        if (m_initialized) {
            if (m_file) {
                fprintf(m_file, "[AIO] Logger shutting down. Total entries: %zu\n", m_total_entries);
                fflush(m_file);
                fclose(m_file);
                m_file = nullptr;
            }
            m_initialized = false;
        }
        LeaveCriticalSection(&m_cs);
    }

    void Log(LogLevel level, const char* format, ...) {
        if (!m_initialized) {
            Init();
        }

        va_list args;
        va_start(args, format);
        char buffer[512];
        vsnprintf(buffer, sizeof(buffer), format, args);
        va_end(args);

        EnterCriticalSection(&m_cs);

        uint64_t now_ms = (uint64_t)GetTickCount64();

        // 1. Write into the ring buffer.
        size_t index = m_head % RING_BUFFER_SIZE;
        m_ring[index].timestamp_ms = now_ms;
        m_ring[index].level = level;
        strncpy_s(m_ring[index].message, buffer, sizeof(m_ring[index].message) - 1);
        m_head++;
        if (m_count < RING_BUFFER_SIZE) {
            m_count++;
        }
        m_total_entries++;

        // 2. Format the log header and the terminal/file output.
        const char* level_str = "INFO ";
        switch (level) {
            case LogLevel::Debug: level_str = "DEBUG"; break;
            case LogLevel::Info:  level_str = "INFO "; break;
            case LogLevel::Warn:  level_str = "WARN "; break;
            case LogLevel::Error: level_str = "ERROR"; break;
            case LogLevel::Fatal: level_str = "FATAL"; break;
        }

        char formatted[600];
        snprintf(formatted, sizeof(formatted), "[+%08llu ms][%s] %s\n", (unsigned long long)now_ms, level_str, buffer);

        // Console debug output (captured by a debugger through OutputDebugStringA).
        OutputDebugStringA(formatted);

        // 3. Persist to the log file.
        if (m_file) {
            fputs(formatted, m_file);
            fflush(m_file);
        }

        LeaveCriticalSection(&m_cs);
        if (level == LogLevel::Error && IsDebuggerPresent() &&
            InterlockedCompareExchange(&m_error_break_fired, 1, 0) == 0) {
            char filter[64]{};
            const DWORD length = GetEnvironmentVariableA(
                "AIO_BREAK_ON_ERROR", filter, static_cast<DWORD>(sizeof(filter)));
            const bool enabled = length > 0 && length < sizeof(filter);
            const bool matches = enabled &&
                (strcmp(filter, "*") == 0 || strstr(buffer, filter) != nullptr);
            if (matches) {
                OutputDebugStringA("[AIO] DebugBreak: filtered AIO_LOG_ERROR matched\n");
                DebugBreak();
            } else {
                InterlockedExchange(&m_error_break_fired, 0);
            }
        }
    }

    size_t GetRecentLogs(LogEntry* out_entries, size_t max_count) {
        EnterCriticalSection(&m_cs);
        size_t available = (m_count < max_count) ? m_count : max_count;
        for (size_t i = 0; i < available; ++i) {
            size_t idx = (m_head - available + i) % RING_BUFFER_SIZE;
            out_entries[i] = m_ring[idx];
        }
        LeaveCriticalSection(&m_cs);
        return available;
    }

private:
    Logger() : m_error_break_fired(0), m_head(0), m_count(0), m_total_entries(0), m_initialized(false), m_file(nullptr) {
        InitializeCriticalSection(&m_cs);
        memset(m_ring, 0, sizeof(m_ring));
        memset(m_file_path, 0, sizeof(m_file_path));
    }

    ~Logger() {
        Shutdown();
        DeleteCriticalSection(&m_cs);
    }

    volatile LONG m_error_break_fired;
    CRITICAL_SECTION m_cs;
    LogEntry m_ring[RING_BUFFER_SIZE];
    size_t m_head;
    size_t m_count;
    size_t m_total_entries;
    bool m_initialized;
    char m_file_path[MAX_PATH];
    FILE* m_file;
};

} // namespace aio

#define AIO_LOG_DEBUG(fmt, ...) ::aio::Logger::Instance().Log(::aio::LogLevel::Debug, fmt, ##__VA_ARGS__)
#define AIO_LOG_INFO(fmt, ...)  ::aio::Logger::Instance().Log(::aio::LogLevel::Info,  fmt, ##__VA_ARGS__)
#define AIO_LOG_WARN(fmt, ...)  ::aio::Logger::Instance().Log(::aio::LogLevel::Warn,  fmt, ##__VA_ARGS__)
#define AIO_LOG_ERROR(fmt, ...) ::aio::Logger::Instance().Log(::aio::LogLevel::Error, fmt, ##__VA_ARGS__)
#define AIO_LOG_FATAL(fmt, ...) ::aio::Logger::Instance().Log(::aio::LogLevel::Fatal, fmt, ##__VA_ARGS__)

#endif // AIO_LOG_H
