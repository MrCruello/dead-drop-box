package org.deaddrop.core;

import io.netty.bootstrap.ServerBootstrap;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.ChannelOption;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.group.ChannelGroup;
import io.netty.channel.group.DefaultChannelGroup;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.handler.codec.http.HttpServerCodec;
import io.netty.handler.timeout.IdleStateHandler;
import io.netty.util.concurrent.DefaultThreadFactory;
import io.netty.util.concurrent.GlobalEventExecutor;
import io.netty.util.concurrent.NonStickyEventExecutorGroup;
import io.netty.util.concurrent.UnorderedThreadPoolEventExecutor;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

/** The HTTP listener. Request handling, including decryption, runs on worker threads and may block. */
final class DropServer implements AutoCloseable {
    static final int MAX_CONNECTIONS = 256;
    static final int MAX_UPLOADS = 4;
    static final int MAX_DOWNLOADS = 16;
    /** Changed only by tests. */
    static int idleSeconds = 60;

    final DropBox box;
    final LoginGuard login;
    final List<IpRange> proxies;
    final String homePage;
    /** What visitors may download: empty when switched off. */
    final List<SenderApps.App> apps;
    final Semaphore uploads = new Semaphore(MAX_UPLOADS);
    final Semaphore downloads = new Semaphore(MAX_DOWNLOADS);
    final ChannelGroup connections = new DefaultChannelGroup(GlobalEventExecutor.INSTANCE);

    private final EventLoopGroup acceptor = new NioEventLoopGroup(1, new DefaultThreadFactory("drop-accept", true));
    private final EventLoopGroup io = new NioEventLoopGroup(2, new DefaultThreadFactory("drop-io", true));
    private final UnorderedThreadPoolEventExecutor threads =
        new UnorderedThreadPoolEventExecutor(8, new DefaultThreadFactory("drop-work", true));
    /** Shares the threads between connections while keeping each connection's events in order. */
    private final NonStickyEventExecutorGroup workers = new NonStickyEventExecutorGroup(threads);

    DropServer(DropBox box) throws IOException {
        this.box = box;
        Settings settings = box.settings();
        login = new LoginGuard(settings);
        proxies = settings.proxies();
        apps = settings.offerApps ? SenderApps.builtIn() : Collections.emptyList();
        homePage = WebPage.home(settings, box.keys(), apps);

        ServerBootstrap bootstrap = new ServerBootstrap().group(acceptor, io).channel(NioServerSocketChannel.class)
            .option(ChannelOption.SO_REUSEADDR, true)
            // Data is read only when asked for, so a slow disk slows the sender instead of filling memory.
            .childOption(ChannelOption.AUTO_READ, false)
            .childHandler(new ChannelInitializer<SocketChannel>() {
                @Override
                protected void initChannel(SocketChannel channel) {
                    if (connections.size() >= MAX_CONNECTIONS) {
                        channel.close();
                        return;
                    }
                    connections.add(channel);
                    channel.pipeline().addLast(new IdleStateHandler(idleSeconds, 0, 0, TimeUnit.SECONDS));
                    channel.pipeline().addLast(new HttpServerCodec());
                    channel.pipeline().addLast(workers, new DropHandler(DropServer.this));
                }
            });
        io.netty.channel.ChannelFuture bound = bootstrap
            .bind(new InetSocketAddress(IpRange.numeric(settings.bindAddress), settings.port)).awaitUninterruptibly();
        if (!bound.isSuccess()) {
            close();
            throw new IOException("Cannot listen on " + settings.bindAddress + " port " + settings.port + ": "
                + bound.cause().getMessage(), bound.cause());
        }
    }

    /** Every wait is bounded, so stopping works even when the program files were replaced while running. */
    @Override
    public void close() {
        acceptor.shutdownGracefully(0, 2, TimeUnit.SECONDS).awaitUninterruptibly(3000);
        connections.close().awaitUninterruptibly(2000);
        io.shutdownGracefully(0, 2, TimeUnit.SECONDS).awaitUninterruptibly(3000);
        threads.shutdown();
        try {
            // Lets a decryption that has already started finish and clean up.
            threads.awaitTermination(10, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
