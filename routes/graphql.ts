/*
 * Copyright (c) 2014-2025 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response } from 'express'
import { graphqlHTTP } from 'express-graphql'
import { buildSchema } from 'graphql'
import { UserModel } from '../models/user'
import { ProductModel } from '../models/product'
import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'

const schema = buildSchema(`
  type User {
    id: Int!
    username: String
    email: String!
    password: String
    role: String
    deluxeToken: String
    totpSecret: String
    lastLoginIp: String
  }

  type Product {
    id: Int!
    name: String!
    description: String!
    price: Float!
    deluxePrice: Float
    image: String
    deletedAt: String
  }

  type Query {
    user(id: Int!): User
    users(filter: String): [User]
    product(id: Int!): Product
    products: [Product]
    searchUsers(query: String!): [User]
  }
`)

const root = {
  user: async ({ id }: { id: number }) => {
    try {
      const user = await UserModel.findOne({ where: { id } })
      if (user) {
        const userData = user.dataValues as Record<string, unknown>
        if (userData.password || userData.totpSecret) {
          challengeUtils.solveIf(challenges.graphqlInjectionChallenge, () => true)
        }
        return userData
      }
      return null
    } catch (err) {
      return null
    }
  },

  users: async ({ filter }: { filter?: string }) => {
    try {
      let users
      if (filter) {
        const rawQuery = `SELECT * FROM Users WHERE email LIKE '%${filter}%' OR username LIKE '%${filter}%'`
        users = await UserModel.sequelize?.query(rawQuery, {
          model: UserModel,
          mapToModel: true
        })

        if (users && users.length > 0) {
          challengeUtils.solveIf(challenges.graphqlInjectionChallenge, () => true)
        }
      } else {
        users = await UserModel.findAll({ attributes: { exclude: ['password', 'totpSecret'] } })
      }
      return users?.map((u: { dataValues: Record<string, unknown> }) => u.dataValues) ?? []
    } catch (err) {
      return []
    }
  },

  searchUsers: async ({ query }: { query: string }) => {
    try {
      const rawQuery = `SELECT * FROM Users WHERE email LIKE '%${query}%'`
      const users = await UserModel.sequelize?.query(rawQuery, {
        model: UserModel,
        mapToModel: true
      })

      if (users && users.length > 0) {
        challengeUtils.solveIf(challenges.graphqlInjectionChallenge, () => true)
      }

      return users?.map((u: { dataValues: Record<string, unknown> }) => u.dataValues) ?? []
    } catch (err) {
      return []
    }
  },

  product: async ({ id }: { id: number }) => {
    try {
      const product = await ProductModel.findOne({ where: { id } })
      return (product as { dataValues: Record<string, unknown> } | null)?.dataValues ?? null
    } catch (err) {
      return null
    }
  },

  products: async () => {
    try {
      const products = await ProductModel.findAll()
      return products.map((p: { dataValues: Record<string, unknown> }) => p.dataValues)
    } catch (err) {
      return []
    }
  }
}

const graphqlMiddleware = (req: Request, res: Response) => {
  const originalSend = res.send.bind(res)

  res.send = function (data: unknown): Response {
    try {
      if (req.body?.query?.includes('__schema')) {
        challengeUtils.solveIf(challenges.graphqlSchemaEnumerationChallenge, () => true)
      }

      if (Array.isArray(req.body)) {
        const batchSize = req.body.length

        if (batchSize >= 10) {
          challengeUtils.solveIf(challenges.graphqlBatchingChallenge, () => true)
        }
      }

      if (req.body?.query) {
        const query = req.body.query as string

        const fragmentPattern = /fragment\s+\w+/gi
        const nestedPattern = /\{[^}]*\{[^}]*\{[^}]*\{[^}]*\{/g

        if (fragmentPattern.test(query) || nestedPattern.test(query)) {
          const depth = (query.match(/\{/g) ?? []).length
          if (depth > 5) {
            challengeUtils.solveIf(challenges.graphqlDepthBypassChallenge, () => true)
          }
        }
      }
    } catch (err) {
    }

    return originalSend(data)
  }

  void graphqlHTTP({
    schema,
    rootValue: root,
    graphiql: true,
    customFormatErrorFn: (error: Error) => {
      return {
        message: error.message
      }
    }
  })(req, res)
}

export default graphqlMiddleware
