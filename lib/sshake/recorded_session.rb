# frozen_string_literal: true

require 'forwardable'
require 'sshake/base_session'
require 'sshake/recorder'
require 'sshake/session'

module SSHake
  # Stands in for a Session, recording the responses to its commands and
  # replaying those already recorded. Everything else is done by the wrapped
  # session, which also holds the settings, so the two never disagree.
  class RecordedSession < BaseSession

    extend Forwardable

    attr_reader :recorder
    attr_reader :session

    def_delegators :@session, :id, :host, :user, :port
    def_delegators :@session, :klogger, :klogger=, :raise_on_error, :raise_on_error=
    def_delegators :@session, :connect, :connected?, :disconnect, :kill!

    # Writes are never recorded or replayed: the data has to reach the server,
    # and the commands contain random temporary names.
    def_delegators :@session, :write_data

    # @param [SSHake::Recorder] recorder
    # @param [SSHake::Session] session
    # @param [Klogger, nil] klogger replaces the wrapped session's logger
    def initialize(recorder, session, klogger: nil, **_options)
      @recorder = recorder
      @session = session
      @session.klogger = klogger if klogger
    end

    def execute(commands, options = nil, &block)
      options = create_options(options, block)
      command_to_execute = prepare_commands(commands, options)

      response = @recorder.play(command_to_execute, options: options, connection: connection_hash)
      if response
        response.command = options.redact(command_to_execute)
      else
        response = @session.execute(commands, without_raising(options))
        record(command_to_execute, options, response)
      end

      handle_response(response, options)
    end

    private

    # A failure has to be returned to be recorded. An ExecutionError can't be
    # rescued for this instead, as it may be from another command, run by one of
    # this command's callbacks.
    def without_raising(options)
      options.dup.tap { |copy| copy.raise_on_error = false }
    end

    def record(command, options, response)
      @recorder.record(command, response, options: options, connection: connection_hash)
      @recorder.save
    end

    def connection_hash
      {
        host: @session.host,
        user: @session.user,
        port: @session.port
      }
    end

  end
end
