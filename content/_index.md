---
title: 'Home'
date: 2023-10-24
type: landing
sections:
  - block: resume-biography
    content:
      username: admin
      text: 人生苦短，把酒倒满。 Danny xia 只是一个热爱 Rust, Golang 编程的 devops 工程师。
    design:
      spacing:
        padding: [0, 0, 0, 0]
      biography:
        style: 'text-align: justify; font-size: 0.8em;'
  - block: collection
    content:
      sort_by: Date
      sort_ascending: false
      filters:
        folders:
          - post
          - kubernetes
          - security
          - golang
          - ai
      archive:
        link: /articles/
        text: See all articles
    design:
      spacing:
        padding: ['3rem', 0, '6rem', 0]
---
