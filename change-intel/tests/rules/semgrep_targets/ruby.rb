class UsersController < ApplicationController
  def search
    # ruleid: sg-rb-sqli
    @users = User.where("name = '#{params[:name]}'")
    # ruleid: sg-rb-sqli
    @users = User.order(params[:sort])
    # ok: sg-rb-sqli
    @users = User.where(name: params[:name])
    # ok: sg-rb-sqli
    @users = User.where("name = ?", params[:name])
  end

  def ping
    # ruleid: sg-rb-command-injection
    system("ping -c 1 #{params[:host]}")
    # ok: sg-rb-command-injection
    system("ping", "-c", "1", params[:host])
  end

  def build
    # ruleid: sg-rb-code-injection
    klass = params[:type].constantize
    # ok: sg-rb-code-injection
    klass = "Report".constantize
  end

  def download
    # ruleid: sg-rb-path-traversal
    send_file Rails.root.join("files", params[:name])
    # ok: sg-rb-path-traversal
    send_file Rails.root.join("files", File.basename(params[:name]))
  end

  def back
    # ruleid: sg-rb-open-redirect
    redirect_to params[:return_to]
    # ok: sg-rb-open-redirect
    redirect_to root_path
  end
end
