package com.mesim.filevalidator.logging;

import org.apache.logging.log4j.core.*;
import org.apache.logging.log4j.core.appender.AbstractAppender;
import org.apache.logging.log4j.core.config.Property;
import org.apache.logging.log4j.core.config.plugins.Plugin;
import org.apache.logging.log4j.core.config.plugins.PluginAttribute;
import org.apache.logging.log4j.core.config.plugins.PluginElement;
import org.apache.logging.log4j.core.config.plugins.PluginFactory;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.Serializable;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

/**
 * 스레드별 로그를 버퍼링했다가 flush() 호출 시 한꺼번에 출력하는 Log4j2 Appender.
 * 버퍼링 중인 스레드의 각 로그 라인에는 파일 처리 내 순번([1], [2], ...)이 자동으로 붙는다.
 *
 * 사용법:
 *   ThreadBufferingAppender.startBuffering();  // 현재 스레드 버퍼링 + 카운터 초기화
 *   try { ... } finally {
 *       ThreadBufferingAppender.flush();        // 버퍼 전체를 atomic하게 출력
 *   }
 *
 * 버퍼링 중이 아닌 스레드(main 등)는 직접 출력한다.
 * flush()와 직접 출력 모두 OUTPUT_LOCK으로 동기화하여 섞이지 않는다.
 */
@Plugin(name = "ThreadBufferingAppender", category = Core.CATEGORY_NAME, elementType = Appender.ELEMENT_TYPE)
public class ThreadBufferingAppender extends AbstractAppender {

    private static final Object OUTPUT_LOCK = new Object();
    private static final ConcurrentMap<Long, List<String>> buffer = new ConcurrentHashMap<>();

    protected ThreadBufferingAppender(String name, Filter filter, Layout<? extends Serializable> layout) {
        super(name, filter, layout, true, Property.EMPTY_ARRAY);
    }

    @PluginFactory
    public static ThreadBufferingAppender createAppender(
            @PluginAttribute("name") String name,
            @PluginElement("Filter") Filter filter,
            @PluginElement("Layout") Layout<? extends Serializable> layout) {
        return new ThreadBufferingAppender(name, filter, layout);
    }

    /** 현재 스레드의 로그 버퍼링을 시작한다. */
    public static void startBuffering() {
        buffer.put(Thread.currentThread().getId(), new ArrayList<>());
    }

    /**
     * 버퍼링 중인 스레드면 버퍼에 추가, 아니면 즉시 출력한다.
     * printResult() 등 로그 외 출력도 버퍼에 포함시킬 때 사용한다.
     */
    public static void print(String text) {
        List<String> lines = buffer.get(Thread.currentThread().getId());
        if (lines != null) {
            lines.add(text);
        } else {
            synchronized (OUTPUT_LOCK) {
                System.out.print(text);
                System.out.flush();
            }
        }
    }

    /**
     * 현재 스레드의 버퍼 내용을 지정된 파일에 쓴다. 버퍼는 유지되며 flush()로 별도 출력한다.
     * 파일이 없으면 생성하고, 상위 디렉토리도 자동으로 생성한다.
     */
    public static void writeBufferToFile(File file) {
        List<String> lines = buffer.get(Thread.currentThread().getId());
        if (lines == null || lines.isEmpty()) return;
        File parent = file.getParentFile();
        if (parent != null) parent.mkdirs();
        try (Writer w = new OutputStreamWriter(new FileOutputStream(file, true), StandardCharsets.UTF_8)) {
            for (String line : lines) {
                w.write(line);
            }
        } catch (IOException ignored) {
            // 아카이브 쓰기 실패는 메인 흐름에 영향을 주지 않는다
        }
    }

    /** 버퍼에 쌓인 로그를 한꺼번에 출력하고 버퍼를 제거한다. */
    public static void flush() {
        List<String> lines = buffer.remove(Thread.currentThread().getId());
        if (lines == null || lines.isEmpty()) return;
        synchronized (OUTPUT_LOCK) {
            for (String line : lines) {
                System.out.print(line);
            }
            System.out.flush();
        }
    }

    @Override
    public void append(LogEvent event) {
        long threadId = event.getThreadId();
        List<String> lines = buffer.get(threadId);
        String formatted = new String(getLayout().toByteArray(event));
        if (lines != null) {
            lines.add(formatted);
        } else {
            synchronized (OUTPUT_LOCK) {
                System.out.print(formatted);
                System.out.flush();
            }
        }
    }
}
